package catalog

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// These synthetic variants measure catalog capacity, not provider availability.
func scaleCatalogBytes(b *testing.B, count int) []byte {
	b.Helper()
	var source compiledCatalog
	if err := decodeStrict(testCatalogJSON, &source, sharedJSON[Pricing]()); err != nil {
		b.Fatal(err)
	}
	ids := make([]string, 0, len(source.Graph.Deployments))
	for id := range source.Graph.Deployments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	original := make(map[string]*compiledDeployment, len(ids))
	for _, id := range ids {
		original[id] = source.Graph.Deployments[id]
	}
	eligible := make([]string, 0, len(ids))
	for _, id := range ids {
		deployment := original[id]
		provider := source.Graph.Routes[sortedRouteIDs(deployment)[0]].ProviderID
		if _, ok := original[provider+"-"+deployment.ModelID]; ok {
			eligible = append(eligible, id)
		}
	}
	if len(eligible) == 0 {
		b.Fatal("no templates with an existing canonical base")
	}
	for n := len(ids); n < count; n++ {
		id := eligible[n%len(eligible)]
		source.Graph.Deployments[fmt.Sprintf("%s-bench-%06d", id, n)] = original[id]
	}
	data, err := json.Marshal(source)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func BenchmarkCatalogScaleDecode(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			data := scaleCatalogBytes(b, count)
			for _, method := range []struct {
				name   string
				decode func([]byte) (compiledCatalog, error)
			}{
				{"standard", func(data []byte) (compiledCatalog, error) {
					var value compiledCatalog
					err := jsonv2.Unmarshal(data, &value, jsonv2.RejectUnknownMembers(true))
					return value, err
				}},
				{"shared", func(data []byte) (compiledCatalog, error) {
					var value compiledCatalog
					err := decodeStrict(data, &value, sharedJSON[Pricing]())
					return value, err
				}},
			} {
				b.Run(method.name, func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(len(data)))
					// A second collection clears temporary encoder buffers from sync.Pool.
					runtime.GC()
					runtime.GC()
					var before runtime.MemStats
					runtime.ReadMemStats(&before)
					b.ResetTimer()
					var decoded compiledCatalog
					for n := 0; n < b.N; n++ {
						var err error
						decoded, err = method.decode(data)
						if err != nil {
							b.Fatal(err)
						}
					}
					b.StopTimer()
					b.ReportMetric(float64(len(data)), "catalog_bytes")
					runtime.GC()
					runtime.GC()
					var after runtime.MemStats
					runtime.ReadMemStats(&after)
					b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)), "retained_heap_bytes")
					runtime.KeepAlive(data)
					runtime.KeepAlive(decoded)
				})
			}
		})
	}
}

func BenchmarkCatalogScaleLoad(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			benchmarkCatalogLoad(b, scaleCatalogBytes(b, count))
		})
	}
}

// BenchmarkCatalogScaleDatedStates loads 10,000 deployments with dated states that each change one
// deployment, as an announced price change does.
func BenchmarkCatalogScaleDatedStates(b *testing.B) {
	for _, states := range []int{0, 8, 32} {
		b.Run(fmt.Sprint(states), func(b *testing.B) {
			var catalog compiledCatalog
			if err := decodeStrict(scaleCatalogBytes(b, 10000), &catalog, sharedJSON[Pricing]()); err != nil {
				b.Fatal(err)
			}
			ids := slices.Sorted(maps.Keys(catalog.Graph.Deployments))
			start := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
			for n := range states {
				catalog.Schedule = append(catalog.Schedule, scheduleEntry{
					Start: start.AddDate(0, 0, n),
					Graph: compiledGraph{Deployments: map[string]*compiledDeployment{ids[n]: catalog.Graph.Deployments[ids[n]]}},
				})
			}
			data, err := json.Marshal(catalog)
			if err != nil {
				b.Fatal(err)
			}
			benchmarkCatalogLoad(b, data)
		})
	}
}

func benchmarkCatalogLoad(b *testing.B, data []byte) {
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	// A second collection clears temporary encoder buffers from sync.Pool.
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	b.ResetTimer()
	var decoded *snapshot
	for n := 0; n < b.N; n++ {
		var err error
		decoded, err = snapshotFromCatalogBytes(data)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(len(data)), "catalog_bytes")
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)), "retained_heap_bytes")
	runtime.KeepAlive(data)
	runtime.KeepAlive(decoded)
}

// Requests pin the release they resolved against, including its root and
// parts. Measure that ownership separately from load-time allocations.
func BenchmarkCatalogReleaseRetained(b *testing.B) {
	root, parts := testFiles(b)
	size := len(root)
	for _, part := range parts {
		size += len(part)
	}
	now := time.Now()
	b.ReportAllocs()
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	b.ResetTimer()
	var release *snapshot
	for n := 0; n < b.N; n++ {
		var err error
		release, err = snapshotFromFiles(root, parts, Identity{}, now)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(size), "artifact_bytes")
	b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)), "retained_heap_bytes")
	runtime.KeepAlive(release)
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
				model.Aliases, model.GroupIDs = nil, []string{model.GroupIDs[0] + "-bench"}
				snap.graph.Models[deployment.ModelID] = model
			}
			snap.graph.Deployments[fmt.Sprintf("%s-bench-%06d", ids[n%len(ids)], n)] = &deployment
		}
		snap.index = newSelectorIndex(snap.graph)
		snap.index.paths = map[string][]servedPath{}
		for modelID, routes := range snap.index.deployments {
			for routeID, deployments := range routes {
				for _, id := range deployments {
					snap.index.paths[modelID] = append(snap.index.paths[modelID], servedPath{route: routeID, deployment: id, unsupported: true})
				}
			}
		}
		now := time.Now()
		one, err := policy.CompileSource([]byte(`{"routing":{"models":{"allow":["gpt-5.6-sol"]}}}`))
		if err != nil {
			b.Fatal(err)
		}
		admitsOne, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: one}})
		if err != nil {
			b.Fatal(err)
		}
		for _, test := range []struct {
			name      string
			selection modelSelection
			policy    *policy.Config
		}{
			{"model", modelSelection{model: "gpt-5.6-sol"}, nil},
			{"group", modelSelection{group: "gpt-5.6"}, nil},
			{"every, one admitted", modelSelection{}, admitsOne},
		} {
			b.Run(fmt.Sprintf("%s/%d", test.name, count), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if selections, err := snap.routingSelections(routingQuery{now: now, route: RouteResponses, policy: test.policy}, test.selection); err != nil || len(selections) == 0 {
						b.Fatalf("%d deployments: %v", len(selections), err)
					}
				}
			})
		}
		b.Run(fmt.Sprintf("unserved/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if snap.unservedSelection(modelSelection{model: "gpt-5.6-sol"}, now) == nil {
					b.Fatal("the model is served")
				}
			}
		})
	}
}
