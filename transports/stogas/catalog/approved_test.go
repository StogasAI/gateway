package catalog

import (
	"bytes"
	"maps"
	"testing"
	"time"
)

func TestApprovedCatalogReplacesAtomicallyAndRetainsRequestSnapshot(t *testing.T) {
	prior := active.Load()
	t.Cleanup(func() { active.Store(prior) })
	root, files := testFiles(t)
	root = bytes.Clone(root)
	identity := Identity{Sequence: 10, Digest: "sha256:" + hexDigest(root)}
	now := time.Now()
	if err := InstallApproved(root, maps.Clone(files), identity, now); err != nil {
		t.Fatal(err)
	}
	retained := active.Load()
	corrupt := bytes.Clone(root)
	corrupt[len(corrupt)-1] ^= 1
	for problem, install := range map[string]func() error{
		"a corrupt root":            func() error { return InstallApproved(corrupt, maps.Clone(files), identity, now) },
		"no sequence":               func() error { return InstallApproved(root, maps.Clone(files), Identity{Digest: identity.Digest}, now) },
		"no digest":                 func() error { return InstallApproved(root, maps.Clone(files), Identity{Sequence: 10}, now) },
		"no file that is in effect": func() error { return InstallApproved(root, nil, identity, now) },
	} {
		if err := install(); err == nil || active.Load() != retained {
			t.Fatalf("a release with %s replaced the current catalog", problem)
		}
	}
	// The signed current set may explicitly withdraw a newer catalog. The loader
	// obeys that selected release; it does not invent a second approval policy.
	identity.Sequence = 9
	if err := InstallApproved(root, maps.Clone(files), identity, now); err != nil {
		t.Fatal(err)
	}
	if active.Load().identity.Sequence != 9 || retained.identity.Sequence != 10 || prior == active.Load() {
		t.Fatal("catalog activation changed an in-flight snapshot")
	}
	// The release holds the files compressed, so a caller that changes its own changes nothing, and
	// the two releases hold the files that they share once.
	for name, data := range files {
		data[0] ^= 1
		file, _ := ActiveFile(name)
		if text, err := file.Text(); err != nil || text[0] == data[0] {
			t.Fatalf("caller retained mutable storage of file %s: %v", name, err)
		}
		if earlier := retained.files[name]; &earlier.compressed[0] != &file.compressed[0] {
			t.Fatalf("two releases hold file %s twice", name)
		}
	}
}
