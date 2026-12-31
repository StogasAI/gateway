package catalog

import (
	"encoding/json"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// scaleRelease is the test catalog with copies of its deployments and their models under other IDs,
// to at least count deployments, of which each model has as many as in the real catalog. The copies
// of a part are a part of their own, with its shared facts, as the build writes a catalog. They
// measure capacity, not what providers offer.
func scaleRelease(tb testing.TB, count int) testRelease {
	tb.Helper()
	release := testCatalogRelease(tb)
	models, hashes := release.root["summaries"].(map[string]any)["models"].(map[string]any), release.chains["graph"].(map[string]any)
	templates := slices.Clone(release.parts)
	const copiesOfModel = 4
	deployments := len(hashes)
	for copies := 0; deployments < count; copies++ {
		deploymentCopy := func(id string) string { return fmt.Sprintf("%s-copy-%04d", id, copies) }
		modelCopy := func(id string) string { return fmt.Sprintf("%s-copy-%04d", id, copies/copiesOfModel) }
		for index, template := range templates {
			named := release.root["parts"].([]any)[index].(map[string]any)
			if named["through"] != nil || named["stogasByok"] == false && named["stogasManaged"] == false {
				continue
			}
			held := template["graph"].(map[string]any)
			graph := map[string]any{"models": map[string]any{}, "deployments": map[string]any{}}
			if records, ok := held["models"].(map[string]any); ok && copies%copiesOfModel == 0 {
				for id, record := range records {
					record, summary := maps.Clone(record.(map[string]any)), maps.Clone(models[id].(map[string]any))
					record["aliases"], summary["aliases"] = []any{}, []any{}
					summary["part"] = len(release.parts)
					graph["models"].(map[string]any)[modelCopy(id)], models[modelCopy(id)] = record, summary
				}
			}
			if records, ok := held["deployments"].(map[string]any); ok {
				for id, record := range records {
					record := maps.Clone(record.(map[string]any))
					record["modelId"] = modelCopy(record["modelId"].(string))
					graph["deployments"].(map[string]any)[deploymentCopy(id)], hashes[deploymentCopy(id)] = record, hashes[id]
					deployments++
				}
			}
			var lists []any
			for _, list := range named["deployments"].([]any) {
				list := maps.Clone(list.(map[string]any))
				copied := map[string]any{}
				for modelID, ids := range list["models"].(map[string]any) {
					named := []any{}
					for _, id := range ids.([]any) {
						named = append(named, deploymentCopy(id.(string)))
					}
					copied[modelCopy(modelID)] = named
				}
				list["models"] = copied
				lists = append(lists, list)
			}
			copied := maps.Clone(named)
			copied["deployments"] = lists
			release.parts = append(release.parts, map[string]any{
				"schema": template["schema"], "facts": template["facts"], "graph": graph, "schedule": []any{},
			})
			release.root["parts"] = append(release.root["parts"].([]any), copied)
		}
	}
	return release
}

func BenchmarkCatalogScaleLoad(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			benchmarkCatalogLoad(b, scaleRelease(b, count))
		})
	}
}

// BenchmarkCatalogScaleDatedStates loads 10,000 deployments with dated states that each change one
// deployment, as an announced price change does.
func BenchmarkCatalogScaleDatedStates(b *testing.B) {
	for _, states := range []int{0, 8, 32} {
		b.Run(fmt.Sprint(states), func(b *testing.B) {
			release := scaleRelease(b, 10000)
			ids := slices.Sorted(maps.Keys(release.chains["graph"].(map[string]any)))
			ids = slices.DeleteFunc(ids, func(id string) bool { return !strings.Contains(id, "-copy-") })
			schedule := func(file map[string]any, entry map[string]any) {
				file["schedule"] = append(file["schedule"].([]any), entry)
			}
			for n := range states {
				id := ids[n]
				start := time.Date(2130, time.January, 1+n, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
				schedule(release.root, map[string]any{"start": start, "summaries": map[string]any{}})
				part, record := release.part("deployments", id), release.record("deployments", id)
				schedule(part, map[string]any{"start": start, "graph": map[string]any{"deployments": map[string]any{id: record}}})
				schedule(release.chains, map[string]any{"start": start, "graph": map[string]any{id: release.chains["graph"].(map[string]any)[id]}})
			}
			benchmarkCatalogLoad(b, release)
		})
	}
}

// benchmarkCatalogLoad loads a release as a gateway installs one, and measures what the gateway
// holds of it afterward.
func benchmarkCatalogLoad(b *testing.B, release testRelease) {
	root, files := release.files(b)
	release = testRelease{}
	size := len(root)
	for _, file := range files {
		size += len(file)
	}
	now := time.Now()
	b.ReportAllocs()
	b.SetBytes(int64(size))
	// A second collection clears temporary encoder buffers from sync.Pool.
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	b.ResetTimer()
	var loaded *snapshot
	for n := 0; n < b.N; n++ {
		var err error
		loaded, err = snapshotFromFiles(root, files, Identity{}, now)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(size), "release_bytes")
	b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)), "retained_heap_bytes")
	runtime.KeepAlive(root)
	runtime.KeepAlive(files)
	runtime.KeepAlive(loaded)
}

// BenchmarkCatalogScaleAnswers measures what a gateway answers from a large catalog, as text and
// compressed: its root, the model list, and the deployments that a key can use whose credentials
// reach everything. The time is that of the last one.
func BenchmarkCatalogScaleAnswers(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		root, files := scaleRelease(b, count).files(b)
		loaded, err := snapshotFromFiles(root, files, Identity{}, time.Now())
		if err != nil {
			b.Fatal(err)
		}
		prior := active.Load()
		b.Cleanup(func() { active.Store(prior) })
		active.Store(loaded)
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			b.ReportAllocs()
			var options, compressed []byte
			for b.Loop() {
				served, ok := ServedDeployments(&RequestInput{}, time.Now())
				if !ok || len(served) < count/2 {
					b.Fatalf("the key can use %d of %d deployments", len(served), count)
				}
				if options, err = json.Marshal(served); err != nil {
					b.Fatal(err)
				}
				compressed = Compress(options)
			}
			models, ok := PublicModels()
			if !ok {
				b.Fatal("the catalog lists no models")
			}
			for name, size := range map[string][2]int{
				"root": {len(root), len(Compress(root))}, "models": {models.Size(), len(models.Gzip())}, "options": {len(options), len(compressed)},
			} {
				b.ReportMetric(float64(size[0]), name+"_bytes")
				b.ReportMetric(float64(size[1]), name+"_gzip_bytes")
			}
		})
	}
}

// BenchmarkSelection finds the deployments that a model field names in catalogs where most
// deployments are of other models, and the error for a model that no deployment serves.
func BenchmarkSelection(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		snap := testSnapshot(b)
		ids := slices.Sorted(maps.Keys(snap.graph.Deployments))
		for n := len(ids); n < count; n++ {
			original := snap.graph.Deployments[ids[n%len(ids)]]
			deployment := *original
			deployment.ModelID = fmt.Sprintf("%s-bench-%05d", original.ModelID, n/8)
			if _, ok := snap.graph.Models[deployment.ModelID]; !ok {
				model := snap.graph.Models[original.ModelID]
				model.Aliases, model.GroupIDs = nil, slices.Clone(model.GroupIDs)
				for i := range model.GroupIDs {
					model.GroupIDs[i] += "-bench"
				}
				snap.graph.Models[deployment.ModelID] = model
			}
			snap.graph.Deployments[fmt.Sprintf("%s-bench-%06d", ids[n%len(ids)], n)] = &deployment
		}
		snap.index = newSelectorIndex(snap.graph)
		snap.index.paths = map[string][]servedPath{}
		for modelID, routes := range snap.index.deployments {
			for routeID, deployments := range routes {
				for _, id := range deployments {
					snap.index.paths[modelID] = append(snap.index.paths[modelID], servedPath{unsupported: true, Selection: policy.Selection{policy.RouteKind: routeID, policy.ModelKind: modelID, policy.DeploymentKind: id}})
				}
			}
		}
		now := time.Now()
		admitting := func(document string) *policy.Config {
			source, err := policy.CompileSource([]byte(document))
			if err != nil {
				b.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				b.Fatal(err)
			}
			return config
		}
		admitsOne, filtersOne := admitting(`{"routing":{"nodes":{"allow":["gpt-5.6-sol"]}}}`), admitting(`{"routing":{"filter":"model.id == 'gpt-5.6-sol'"}}`)
		for _, test := range []struct {
			name      string
			selection policy.Selection
			policy    *policy.Config
		}{
			{"model", policy.Selection{policy.ModelKind: "gpt-5.6-sol"}, nil},
			{"group", policy.Selection{policy.GroupKind: "gpt-5.6"}, nil},
			{"every, one admitted", policy.Selection{}, admitsOne},
			{"every, one left by a filter", policy.Selection{}, filtersOne},
		} {
			b.Run(fmt.Sprintf("%s/%d", test.name, count), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					query := routingQuery{now: now, state: snap, route: RouteResponses, selection: test.selection, policy: test.policy, budget: policy.NewCELBudget()}
					if selections, err := query.selections(); err != nil || len(selections) == 0 {
						b.Fatalf("%d deployments: %v", len(selections), err)
					}
				}
			})
		}
		b.Run(fmt.Sprintf("the policies that leave deployments out/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				query := routingQuery{now: now, state: snap, route: RouteResponses, policy: admitsOne, budget: policy.NewCELBudget()}
				if refusals := query.routedOut(); len(refusals) != 1 {
					b.Fatalf("%d policies", len(refusals))
				}
			}
		})
		b.Run(fmt.Sprintf("unserved/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if snap.unservedSelection(policy.Selection{policy.ModelKind: "gpt-5.6-sol"}, now) == nil {
					b.Fatal("the model is served")
				}
			}
		})
	}
}
