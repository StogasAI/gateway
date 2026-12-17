package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// A gateway that cannot call a provider keeps a catalog that it serves in full: it refuses to
// start on a catalog that serves the provider, and refuses one that Control approves later.
func TestGatewayRefusesACatalogThatServesAWithheldProvider(t *testing.T) {
	before := active.Load()
	t.Cleanup(func() {
		withheld.Store(nil)
		active.Store(before)
	})
	root, files, err := readTestCatalog()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(root)
	identity := Identity{Sequence: 2, Digest: "sha256:" + hex.EncodeToString(sum[:])}

	// The test catalog serves Chutes.
	err = WithholdProviders(ProviderChutes)
	if err == nil || !strings.Contains(err.Error(), "chutes-") || !strings.Contains(err.Error(), "which this gateway cannot call") {
		t.Fatalf("a gateway without Chutes started on a catalog that serves it: %v", err)
	}
	if err := InstallApproved(root, files, identity, time.Time{}); err == nil || active.Load().identity == identity {
		t.Fatalf("a gateway without Chutes installed a catalog that serves it: %v", err)
	}

	// Withholding a provider that the catalog does not serve changes nothing.
	if err := WithholdProviders("unserved"); err != nil {
		t.Fatal(err)
	}
	if err := InstallApproved(root, files, identity, time.Time{}); err != nil || active.Load().identity != identity {
		t.Fatalf("the catalog was refused: %v", err)
	}
}

// The catalog that the gateway ships with serves no Chutes deployment, so a gateway starts on it
// without the key of Stogas's own Chutes account.
func TestFallbackNeedsNoChutesKey(t *testing.T) {
	root, files, err := Fallback()
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := snapshotFromFiles(root, files, Identity{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	withheld.Store(&[]schemas.ModelProvider{ProviderChutes})
	t.Cleanup(func() { withheld.Store(nil) })
	if err := fallback.servesWithheld(); err != nil {
		t.Fatal(err)
	}
}
