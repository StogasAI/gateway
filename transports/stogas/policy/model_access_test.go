package policy

import "testing"

func TestModelAccessServesByAuthorModelAndDeployment(t *testing.T) {
	// The catalog reads "sonnet" as an alias of the model, and "old-author" as one of the author.
	names := NewNames(func(kind, name string) (string, bool) {
		switch kind + ":" + name {
		case "model:sonnet":
			return "claude-sonnet-5-5", true
		case "author:old-author":
			return "anthropic", true
		}
		return "", false
	})
	serves := func(access *ModelAccess, author, model, deployment string) bool {
		return access.Serves(names, author, model, deployment)
	}
	if !serves(nil, "anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5") {
		t.Fatal("a credential without model access must serve every model")
	}
	only := &ModelAccess{Mode: "only", Authors: []string{"google"}, Models: []string{"sonnet"}, Deployments: []string{"aws-claude-opus-5-5-us"}}
	for _, tc := range []struct {
		author, model, deployment string
		want                      bool
	}{
		{"google", "gemini-4-neon", "google-cloud-gemini-4-neon", true},
		{"anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5", true},
		{"anthropic", "claude-opus-5-5", "aws-claude-opus-5-5-us", true},
		{"anthropic", "claude-opus-5-5", "aws-claude-opus-5-5", false},
		{"xai", "grok-4.7", "google-cloud-grok-4.7", false},
	} {
		if got := serves(only, tc.author, tc.model, tc.deployment); got != tc.want {
			t.Errorf("only: %s served = %v, want %v", tc.deployment, got, tc.want)
		}
	}
	except := &ModelAccess{Mode: "except", Authors: []string{"old-author"}, Models: []string{}, Deployments: []string{}}
	if serves(except, "anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5") {
		t.Error("except: an author named by an alias must not be served")
	}
	if !serves(except, "amazon", "nova-3", "aws-nova-3") {
		t.Error("except: an author that the access does not name must be served")
	}
	// A name that the catalog does not list matches nothing, so the access serves nothing by it.
	unknown := &ModelAccess{Mode: "only", Models: []string{"no-such-model"}}
	if serves(unknown, "anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5") {
		t.Error("only: a name that the catalog lacks must match nothing")
	}
	// Another catalog reads the same names anew.
	other := NewNames(func(string, string) (string, bool) { return "", false })
	if only.Serves(other, "anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5") {
		t.Error("a catalog without the alias must not read it as the model")
	}
	if !only.Serves(names, "anthropic", "claude-sonnet-5-5", "aws-claude-sonnet-5-5") {
		t.Error("the first catalog must read the alias again")
	}
	if (&ModelAccess{Mode: "only"}).Valid() || (&ModelAccess{Mode: "some", Models: []string{"a"}}).Valid() || !only.Valid() || !(*ModelAccess)(nil).Valid() {
		t.Error("Valid must refuse an access without names or with an unknown mode")
	}
}
