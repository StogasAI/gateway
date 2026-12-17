// Package catalogtest holds the catalog that the gateway's tests read. It began as the catalog's
// source as it stood then, with each retirement date a century later, so a change to the real
// catalog cannot change what a test checks, and no record retires while the tests run. A test
// that needs another record adds it to data, which the catalog's own build compiles into
// generated.
package catalogtest

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

//go:embed generated
var generated embed.FS

// Files returns the test catalog's root and every file that it names, by SHA-256 in hex.
func Files() ([]byte, map[string][]byte, error) {
	files, err := fs.Sub(generated, "generated")
	if err != nil {
		return nil, nil, err
	}
	return catalog.ReadBuild(files)
}

// Install makes the test catalog the active catalog, with every record, as a gateway reads its
// fallback.
func Install() error {
	root, files, err := Files()
	if err != nil {
		return err
	}
	return install(root, files)
}

// UseFallback makes the catalog that the gateway embeds the active catalog until the test ends,
// for a test that checks the gateway against every record that the gateway can serve.
func UseFallback(tb testing.TB) {
	tb.Helper()
	root, files, err := catalog.Fallback()
	if err == nil {
		err = install(root, files)
	}
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := Install(); err != nil {
			tb.Error(err)
		}
	})
}

// FallbackServes reports whether Stogas serves a route of the provider in the catalog that the
// gateway embeds.
func FallbackServes(tb testing.TB, provider string) bool {
	tb.Helper()
	root, _, err := catalog.Fallback()
	if err != nil {
		tb.Fatal(err)
	}
	var listed struct {
		Parts     []catalog.Serving `json:"parts"`
		Summaries struct {
			Routes map[string]struct {
				Part       int    `json:"part"`
				ProviderID string `json:"providerId"`
			} `json:"routes"`
		} `json:"summaries"`
	}
	if err := json.Unmarshal(root, &listed); err != nil {
		tb.Fatal(err)
	}
	for _, route := range listed.Summaries.Routes {
		if route.ProviderID == provider && listed.Parts[route.Part].Serves() {
			return true
		}
	}
	return false
}

// UseFallbackOf is UseFallback for a test of one provider's code. While the embedded catalog
// serves no route of the provider, the test keeps the test catalog, whose records of the provider
// stay served, so that code which the catalog has switched off stays tested and reads the
// shipped records again once the catalog serves them.
func UseFallbackOf(tb testing.TB, provider string) {
	tb.Helper()
	if FallbackServes(tb, provider) {
		UseFallback(tb)
	}
}

// install makes a build the active catalog, as the first release that a gateway approves.
func install(root []byte, files map[string][]byte) error {
	sum := sha256.Sum256(root)
	return catalog.InstallApproved(root, files, catalog.Identity{
		Sequence: 1,
		Digest:   "sha256:" + hex.EncodeToString(sum[:]),
	}, time.Time{})
}

// Records returns the models, routes and deployments that the parts among a release's files hold,
// by kind and ID, each deployment with the facts that its part names by position in their place.
func Records(files map[string][]byte) (map[string]map[string]json.RawMessage, error) {
	records := map[string]map[string]json.RawMessage{}
	for name, data := range files {
		var part struct {
			Facts map[string][]json.RawMessage          `json:"facts"`
			Graph map[string]map[string]json.RawMessage `json:"graph"`
		}
		if err := json.Unmarshal(data, &part); err != nil {
			return nil, fmt.Errorf("read catalog file %s: %w", name, err)
		}
		// The file of chain hashes holds no facts and no records.
		if part.Facts == nil {
			continue
		}
		for id, deployment := range part.Graph["deployments"] {
			whole, err := withFacts(deployment, part.Facts)
			if err != nil {
				return nil, fmt.Errorf("read deployment %s: %w", id, err)
			}
			part.Graph["deployments"][id] = whole
		}
		for kind, held := range part.Graph {
			if records[kind] == nil {
				records[kind] = map[string]json.RawMessage{}
			}
			maps.Copy(records[kind], held)
		}
	}
	return records, nil
}

// withFacts puts each shared fact of a deployment and of its routes in place of its position.
func withFacts(deployment json.RawMessage, facts map[string][]json.RawMessage) (json.RawMessage, error) {
	var record map[string]json.RawMessage
	if err := json.Unmarshal(deployment, &record); err != nil {
		return nil, err
	}
	var routes map[string]map[string]json.RawMessage
	if err := json.Unmarshal(record["routes"], &routes); err != nil {
		return nil, err
	}
	for _, named := range append([]map[string]json.RawMessage{record}, slices.Collect(maps.Values(routes))...) {
		for name, values := range facts {
			at, ok := named[name]
			if !ok {
				continue
			}
			var position int
			if err := json.Unmarshal(at, &position); err != nil {
				return nil, fmt.Errorf("position of %s: %w", name, err)
			}
			named[name] = values[position]
		}
	}
	var err error
	if record["routes"], err = json.Marshal(routes); err != nil {
		return nil, err
	}
	return json.Marshal(record)
}
