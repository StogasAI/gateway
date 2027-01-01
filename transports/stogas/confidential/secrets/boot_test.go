package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var testSettings = map[string]string{"DATABASE_SCHEMA": "public", "INFERENCE_TOKEN_KEY": "public keys"}

var testSecrets = map[string]string{"API_KEY_PEPPER": "pepper", "BYOK_ENCRYPTION_SECRET": "key", "DATABASE_URL": "postgres://"}

func sealedValues(t *testing.T, change map[string]string) []byte {
	t.Helper()
	values := maps.Clone(testSecrets)
	maps.Copy(values, change)
	encoded, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestBootValuesInstallOnceAndEraseOwnedBytes(t *testing.T) {
	store := NewStore()
	valid := sealedValues(t, nil)
	var installed atomic.Int32
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if store.InstallBoot(testSettings, valid) == nil {
				installed.Add(1)
			}
		})
	}
	group.Wait()
	if installed.Load() != 1 || !store.Ready() {
		t.Fatal("boot values installed more than once")
	}
	for name, want := range map[string]string{"DATABASE_SCHEMA": "public", "API_KEY_PEPPER": "pepper"} {
		if value, ok := store.Get(name); !ok || string(value.Value) != want {
			t.Fatalf("%s is %q", name, value.Value)
		}
	}
	owned := store.secrets["API_KEY_PEPPER"].Value
	copy, _ := store.Get("API_KEY_PEPPER")
	copy.Value[0] = '!'
	if string(owned) != "pepper" {
		t.Fatal("caller changed retained secret")
	}
	store.Close()
	store.Close()
	if store.Ready() || !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("close retained owned secret bytes")
	}
	if store.InstallBoot(testSettings, valid) == nil {
		t.Fatal("closed store reopened")
	}
}

// Nothing of a release that is incomplete or ambiguous counts, and its error names no value.
func TestBootValuesRefuseAnythingButCompleteNamedValues(t *testing.T) {
	for name, test := range map[string]struct {
		settings map[string]string
		secrets  []byte
	}{
		"no settings":                 {nil, sealedValues(t, nil)},
		"no secrets":                  {testSettings, []byte(`{}`)},
		"null":                        {testSettings, []byte(`null`)},
		"a list of secrets":           {testSettings, []byte(`[{"name":"API_KEY_PEPPER","plaintext":"pepper"}]`)},
		"a secret that is no text":    {testSettings, []byte(`{"API_KEY_PEPPER":{"value":"pepper"}}`)},
		"trailing text":               {testSettings, append(sealedValues(t, nil), "pepper"...)},
		"an empty secret":             {testSettings, sealedValues(t, map[string]string{"API_KEY_PEPPER": ""})},
		"an invalid name":             {testSettings, sealedValues(t, map[string]string{"pepper": "pepper"})},
		"a setting that is a secret":  {map[string]string{"DATABASE_SCHEMA": "public", "INFERENCE_TOKEN_KEY": "public keys", "API_KEY_PEPPER": "pepper"}, sealedValues(t, nil)},
		"an invalid name of settings": {map[string]string{"DATABASE_SCHEMA": "public", "INFERENCE_TOKEN_KEY": "public keys", "A-B": "pepper"}, sealedValues(t, nil)},
	} {
		store := NewStore()
		err := store.InstallBoot(test.settings, test.secrets)
		if !errors.Is(err, ErrInvalidReleaseContents) || store.Ready() {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(err.Error(), "pepper") {
			t.Fatalf("%s: the error repeats a value: %v", name, err)
		}
		// A refused release leaves the store empty for a valid one.
		if err := store.InstallBoot(testSettings, sealedValues(t, nil)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if (*Store)(nil).InstallBoot(testSettings, sealedValues(t, nil)) == nil {
		t.Fatal("installed into no store")
	}
}
