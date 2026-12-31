package catalog

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// testCatalog is the catalog that the gateway's tests read, which catalogtest installs for the
// other packages.
//
//go:embed catalogtest/generated
var testCatalog embed.FS

func readTestCatalog() ([]byte, map[string][]byte, error) {
	files, err := fs.Sub(testCatalog, "catalogtest/generated")
	if err != nil {
		return nil, nil, err
	}
	return ReadBuild(files)
}

// testFiles is the test catalog's root and every file that it names, by SHA-512 in hex.
func testFiles(tb testing.TB) ([]byte, map[string][]byte) {
	tb.Helper()
	root, files, err := readTestCatalog()
	if err != nil {
		tb.Fatal(err)
	}
	return root, files
}

// testSnapshot reads the test catalog with every record, as a gateway reads its fallback.
func testSnapshot(tb testing.TB) *snapshot {
	tb.Helper()
	root, files := testFiles(tb)
	snap, err := snapshotFromFiles(root, files, Identity{}, time.Time{})
	if err != nil {
		tb.Fatalf("parse the test catalog: %v", err)
	}
	return snap
}

// testCatalogJSON is the test catalog as the gateway reads it, with every record, as one
// document: the graph, the chain hashes, each dated state's changes and the selectors that have
// retired. Tests change it and read it with snapshotFromCatalogBytes.
var testCatalogJSON = func() []byte {
	root, files, err := readTestCatalog()
	if err != nil {
		panic(err)
	}
	named, err := namedFiles(root)
	if err != nil {
		panic(err)
	}
	compiled, err := assemble(root, named, files, time.Time{})
	if err != nil {
		panic(err)
	}
	data, err := json.Marshal(compiled)
	if err != nil {
		panic(err)
	}
	return data
}()

// TestMain makes the test catalog the active catalog, as a gateway reads its fallback.
func TestMain(m *testing.M) {
	root, files, err := readTestCatalog()
	if err != nil {
		panic(err)
	}
	snap, err := snapshotFromFiles(root, files, Identity{}, time.Time{})
	if err != nil {
		panic(err)
	}
	active.Store(snap)
	os.Exit(m.Run())
}

// useFallback makes the fallback the active catalog until the test ends, for a test that checks
// the gateway against every record that the gateway can serve.
func useFallback(tb testing.TB) *snapshot {
	tb.Helper()
	snap, err := loadSnapshot()
	if err != nil {
		tb.Fatalf("load the fallback: %v", err)
	}
	prior := active.Swap(snap)
	tb.Cleanup(func() { active.Store(prior) })
	return snap
}

func snapshotFromCatalogBytes(data []byte) (*snapshot, error) {
	var compiled compiledCatalog
	if err := decodeStrict(data, &compiled); err != nil {
		return nil, fmt.Errorf("decode catalog: %w", err)
	}
	return snapshotFromCompiled(compiled)
}

// testRelease is a release's root, parts and chain hashes as JSON values. A test changes them and
// then writes them, which names each file in the root by its new digest and size.
type testRelease struct {
	root   map[string]any
	parts  []map[string]any
	chains map[string]any
}

func testCatalogRelease(tb testing.TB) testRelease {
	tb.Helper()
	root, files := testFiles(tb)
	var release testRelease
	if err := json.Unmarshal(root, &release.root); err != nil {
		tb.Fatal(err)
	}
	read := func(named any) map[string]any {
		var file map[string]any
		if err := json.Unmarshal(files[named.(map[string]any)["sha512"].(string)], &file); err != nil {
			tb.Fatal(err)
		}
		return file
	}
	for _, part := range release.root["parts"].([]any) {
		release.parts = append(release.parts, read(part))
	}
	release.chains = read(release.root["chains"])
	return release
}

// summary is the root's summary of a model or route.
func (r testRelease) summary(kind, id string) map[string]any {
	return r.root["summaries"].(map[string]any)[kind].(map[string]any)[id].(map[string]any)
}

// lists yields each list of deployments of the root with the position of its part.
func (r testRelease) lists() iter.Seq2[int, map[string]any] {
	return func(yield func(int, map[string]any) bool) {
		for position, part := range r.root["parts"].([]any) {
			for _, list := range part.(map[string]any)["deployments"].([]any) {
				if !yield(position, list.(map[string]any)) {
					return
				}
			}
		}
	}
}

// list is the list in which the root names a deployment, with the position of its part.
func (r testRelease) list(id string) (int, map[string]any) {
	for position, list := range r.lists() {
		for _, ids := range list["models"].(map[string]any) {
			if slices.Contains(ids.([]any), any(id)) {
				return position, list
			}
		}
	}
	panic("the root lists no deployment " + id)
}

// unlist takes a deployment out of its list and returns a list of its own like it.
func (r testRelease) unlist(id string) map[string]any {
	_, list := r.list(id)
	own := maps.Clone(list)
	for modelID, ids := range list["models"].(map[string]any) {
		if at := slices.Index(ids.([]any), any(id)); at >= 0 {
			list["models"].(map[string]any)[modelID] = slices.Delete(ids.([]any), at, at+1)
			own["models"] = map[string]any{modelID: []any{id}}
		}
	}
	return own
}

// addList adds a list of deployments beside the part at a position.
func (r testRelease) addList(position int, list map[string]any) {
	part := r.root["parts"].([]any)[position].(map[string]any)
	part["deployments"] = append(part["deployments"].([]any), list)
}

// setDate makes a deployment retire on a date, in its record and in the root.
func (r testRelease) setDate(id, date string) {
	r.record("deployments", id)["retirementDate"] = date
	position, _ := r.list(id)
	own := r.unlist(id)
	own["retirementDate"] = date
	r.addList(position, own)
}

// part is the part where the root places a model, route or deployment.
func (r testRelease) part(kind, id string) map[string]any {
	if kind == "deployments" {
		position, _ := r.list(id)
		return r.parts[position]
	}
	return r.parts[int(r.summary(kind, id)["part"].(float64))]
}

// records are the records of one kind in the part of a model, route or deployment.
func (r testRelease) records(kind, id string) map[string]any {
	return r.part(kind, id)["graph"].(map[string]any)[kind].(map[string]any)
}

func (r testRelease) record(kind, id string) map[string]any {
	return r.records(kind, id)[id].(map[string]any)
}

// setFact gives a deployment a value of a shared fact of its own, on the record or else on every
// route.
func (r testRelease) setFact(id, field string, value any) {
	facts, record := r.part("deployments", id)["facts"].(map[string]any), r.record("deployments", id)
	facts[field] = append(facts[field].([]any), value)
	position := len(facts[field].([]any)) - 1
	if _, own := record[field]; own {
		record[field] = position
		return
	}
	for _, route := range record["routes"].(map[string]any) {
		route.(map[string]any)[field] = position
	}
}

func (r testRelease) files(tb testing.TB) ([]byte, map[string][]byte) {
	tb.Helper()
	files := make(map[string][]byte, len(r.parts)+1)
	write := func(named any, value map[string]any) {
		data, err := json.Marshal(value)
		if err != nil {
			tb.Fatal(err)
		}
		name := hexDigest(data)
		file := named.(map[string]any)
		file["sha512"], file["size"] = name, len(data)
		files[name] = data
	}
	for index, part := range r.parts {
		write(r.root["parts"].([]any)[index], part)
	}
	write(r.root["chains"], r.chains)
	root, err := json.Marshal(r.root)
	if err != nil {
		tb.Fatal(err)
	}
	return root, files
}

// The test catalog's last dated part holds the records that retire last, on 2128-03-11, so it
// leaves at 12:00 UTC on 2128-03-12.
var datedPartLeaves = time.Date(2128, time.March, 12, 12, 0, 0, 0, time.UTC)

func TestReleaseLeavesRecordsOutOnceTheyRetire(t *testing.T) {
	root, files := testFiles(t)
	named, err := namedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	// Parts of what Stogas does not serve come last and are never in effect.
	served := slices.DeleteFunc(slices.Clone(named.Parts), func(part partFile) bool { return !part.Serves() })
	if len(served) == len(named.Parts) || named.Parts[len(named.Parts)-1].Serves() {
		t.Fatal("the test catalog's last part does not list what Stogas does not serve")
	}
	var dated, undated []File
	for _, part := range served {
		switch {
		case part.Through == nil:
			undated = append(undated, part.File)
		case *part.Through == "2128-03-11":
			dated = append(dated, part.File)
		}
	}
	if len(dated) == 0 {
		t.Fatal("no part of the test catalog that Stogas serves leaves last")
	}
	// Dated parts whose records all retired earlier have left already.
	before := datedPartLeaves.Add(-time.Nanosecond)
	inEffect, err := FilesInEffect(root, before)
	if want := append(slices.Concat(undated, dated), named.Chains); err != nil || !slices.Equal(inEffect, want) {
		t.Fatalf("files in effect before the dated parts leave: %v, %v, want %v", inEffect, err, want)
	}
	after, err := FilesInEffect(root, datedPartLeaves)
	if err != nil || !slices.Equal(after, append(slices.Clone(undated), named.Chains)) {
		t.Fatalf("files in effect once the dated parts leave: %v, %v", after, err)
	}

	// Until then, the parts' records that have not retired serve, and the others name the day
	// that they retired.
	snap, err := snapshotFromFiles(root, files, Identity{}, before)
	if err != nil {
		t.Fatal(err)
	}
	if deployment, ok := snap.graph.Deployments["azure-gpt-6-luna"]; !ok || *deployment.RetirementDate != "2128-03-11" {
		t.Fatalf("a deployment that retires on 2128-03-11 left before it retired: %#v", deployment)
	}
	for selector, date := range map[string]string{
		"deepseek-v4-flash-0423":       "2128-02-20",
		"azure-deepseek-v4-flash-0423": "2128-02-20",
		"azure-gpt-5.6-luna":           "2128-01-11",
	} {
		if _, served := snap.graph.Deployments[selector]; served {
			t.Fatalf("retired %s is still in the graph", selector)
		}
		if _, err := snap.parseModelSelection(selector); PublicError(err) != modelRetired(date) {
			t.Fatalf("%s: %v, want it retired on %s", selector, err, date)
		}
	}
	if _, ok := snap.graph.Models["deepseek-v4-flash-0423"]; ok {
		t.Fatal("a model whose deployments retired is still in the graph")
	}

	// Once the parts leave, the release loads without them, and every one of their records names
	// the day that it retired.
	held := make(map[string][]byte, len(after))
	for _, file := range after {
		held[file.SHA512] = files[file.SHA512]
	}
	if _, err := snapshotFromFiles(root, held, Identity{}, before); err == nil || !strings.Contains(err.Error(), "in effect but missing") {
		t.Fatalf("a release without a part in effect loaded: %v", err)
	}
	snap, err = snapshotFromFiles(root, held, Identity{}, datedPartLeaves)
	if err != nil {
		t.Fatal(err)
	}
	for id, deployment := range snap.graph.Deployments {
		if deployment.RetirementDate != nil {
			t.Fatalf("deployment %s of a dated part is in the graph", id)
		}
	}
	if _, err := snap.parseModelSelection("deployment:azure-gpt-6-luna"); PublicError(err) != modelRetired("2128-03-11") {
		t.Fatalf("azure-gpt-6-luna: %v, want it retired on 2128-03-11", err)
	}
	if len(snap.files) != len(held) || slices.ContainsFunc(dated, func(file File) bool { _, ok := snap.files[file.SHA512]; return ok }) {
		t.Fatal("the release holds a file that it did not come with")
	}
}

// A model field that names what has retired gets model_retired with the day on which it retired,
// for every kind of term and their combinations, whether the day ended while the release served or
// before it loaded. What still serves somewhere does not.
func TestRetiredSelectionsNameTheirDayWheneverTheyRetired(t *testing.T) {
	restoreActiveCatalog(t)
	root, files := testFiles(t)
	noon := func(year int, month time.Month, day int) time.Time {
		return time.Date(year, month, day, 12, 0, 0, 0, time.UTC)
	}
	type check struct {
		field string
		want  variant
		// date is the day that the field names as retired once the instant passes; empty when
		// something that it selects still serves.
		date string
	}
	for _, retirement := range []struct {
		ends   time.Time
		route  Route
		checks []check
	}{{
		// gpt-oss, its one model and both of its Azure deployments retire on 2127-09-15.
		ends: noon(2127, time.September, 16), route: RouteChat,
		checks: []check{
			{field: "group:gpt-oss", date: "2127-09-15"},
			{field: "gpt-oss-120b", date: "2127-09-15"},
			{field: "openai/gpt-oss-120b", date: "2127-09-15"},
			{field: "deployment:azure-gpt-oss-120b-v1-us", date: "2127-09-15"},
			{field: "provider:azure group:gpt-oss", date: "2127-09-15"},
		},
	}, {
		// Azure's Claude Opus 5.5 retires on 2127-09-18, and Anthropic's goes on.
		ends: noon(2127, time.September, 19), route: RouteChat,
		checks: []check{
			{field: "provider:azure claude-opus-5-5", date: "2127-09-18"},
			{field: "route:azure-anthropic-messages claude-opus-5-5", date: "2127-09-18"},
			{field: "author:anthropic provider:azure"},
			{field: "deployment:azure-claude-opus-5-5-v2-us", date: "2127-09-18"},
			{field: "claude-opus-5-5"},
			{field: "group:claude-opus provider:anthropic"},
		},
	}, {
		// Azure's Fast deployments retire before its Standard ones, so a Fast request for the
		// model finds no Fast deployment on Azure, but the model has not retired there.
		ends: noon(2127, time.January, 16), route: RouteChat,
		checks: []check{
			{field: "deployment:azure-claude-opus-5-5-v2-fast", date: "2127-01-15"},
			{field: "provider:azure claude-opus-5-5", want: variant{tier: TierFast}},
		},
	}, {
		// A route retires before the deployments that another route serves.
		ends: noon(2128, time.March, 12), route: RouteResponses,
		checks: []check{
			{field: "route:azure-responses", date: "2128-03-11"},
			{field: "route:azure-responses gpt-6-luna", date: "2128-03-11"},
			// Every Azure deployment of OpenAI's models has retired by then.
			{field: "author:openai provider:azure", date: "2128-03-11"},
			{field: "provider:azure group:gpt-6", date: "2128-03-11"},
		},
	}} {
		loaded := map[string]time.Time{"before": retirement.ends.Add(-time.Hour), "at": retirement.ends}
		for when, at := range loaded {
			held := files
			if when == "at" {
				// Once a part's records have all retired, a release comes without it.
				inEffect, err := FilesInEffect(root, at)
				if err != nil {
					t.Fatal(err)
				}
				held = make(map[string][]byte, len(inEffect))
				for _, file := range inEffect {
					held[file.SHA512] = files[file.SHA512]
				}
			}
			snap, err := snapshotFromFiles(root, held, Identity{}, at)
			if err != nil {
				t.Fatalf("load %s %s: %v", when, retirement.ends, err)
			}
			active.Store(snap)
			for _, check := range retirement.checks {
				if when == "before" {
					_, err := selectModels(stateAt(retirement.ends.Add(-time.Nanosecond)), retirement.ends.Add(-time.Nanosecond), retirement.route, check.field, check.want)
					if apiErr, ok := err.(APIError); ok && apiErr.Code == "model_retired" {
						t.Fatalf("%q retired before %s: %v", check.field, retirement.ends, err)
					}
				}
				_, err := selectModels(stateAt(retirement.ends), retirement.ends, retirement.route, check.field, check.want)
				refusal := PublicError(err)
				switch {
				case check.date == "" && refusal.Code == "model_retired":
					t.Fatalf("loaded %s %s: %q retired although some of it serves: %v", when, retirement.ends, check.field, err)
				case check.date != "" && refusal != modelRetired(check.date):
					t.Fatalf("loaded %s %s: %q: %v, want it retired on %s", when, retirement.ends, check.field, err, check.date)
				}
			}
		}
	}
}

// The test catalog's one deployment that Stogas does not serve, through its one route of the same.
const (
	unsupportedDeployment = "openai-gpt-5.5-2026-04-23-batch"
)

// A model field that names only what Stogas does not serve gets model_unavailable, without a
// reason, while a model that Stogas serves elsewhere goes on. The gateway never reads the part
// that holds these records, so a release loads without it.
func TestUnservedSelectionsAreRefused(t *testing.T) {
	restoreActiveCatalog(t)
	root, files := testFiles(t)
	named, err := namedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	held := maps.Clone(files)
	for _, part := range named.Parts {
		if !part.Serves() {
			delete(held, part.SHA512)
		}
	}
	if len(held) == len(files) {
		t.Fatal("the test catalog has no part of what Stogas does not serve")
	}
	for when, loaded := range map[string]map[string][]byte{"with every part": files, "without the unserved part": held} {
		snap, err := snapshotFromFiles(root, loaded, Identity{}, time.Time{})
		if err != nil {
			t.Fatalf("load %s: %v", when, err)
		}
		if _, ok := snap.graph.Deployments[unsupportedDeployment]; ok {
			t.Fatalf("loaded %s: a deployment that Stogas does not serve is in the graph", when)
		}
		active.Store(snap)
		for field, unsupported := range map[string]bool{
			unsupportedDeployment:                       true,
			"deployment:" + unsupportedDeployment:       true,
			"route:openai-batch":                        true,
			"route:openai-batch gpt-5.5-2026-04-23":     true,
			"provider:openai route:openai-batch":        true,
			"gpt-5.5-2026-04-23":                        false,
			"provider:openai gpt-5.5-2026-04-23":        false,
			"route:openai-responses gpt-5.5-2026-04-23": false,
		} {
			_, err := selectModels(stateAt(time.Now()), time.Now(), RouteResponses, field, variant{})
			if got := PublicError(err) == modelUnsupported(); got != unsupported {
				t.Fatalf("loaded %s: %q: %v, want it unserved: %t", when, field, err, unsupported)
			}
		}
	}

	// A term that retired goes first, whatever the order: Azure's gpt-oss deployments retire on
	// 2127-09-15.
	retired := time.Date(2127, time.September, 16, 12, 0, 0, 0, time.UTC)
	snap, err := snapshotFromFiles(root, held, Identity{}, retired)
	if err != nil {
		t.Fatal(err)
	}
	active.Store(snap)
	for _, field := range []string{"route:openai-batch azure-gpt-oss-120b-v1-us", "azure-gpt-oss-120b-v1-us route:openai-batch"} {
		if _, err := selectModels(stateAt(retired), retired, RouteResponses, field, variant{}); PublicError(err) != modelRetired("2127-09-15") {
			t.Fatalf("%q: %v, want it retired on 2127-09-15", field, err)
		}
	}
}

// The catalog lists the whole market, also what no provider offers and what Stogas does not serve.
// So a field that names a listed record finds a deployment or learns why none serves, at any time,
// and never that the catalog has no such record.
func TestListedRecordsAreNeverUnknown(t *testing.T) {
	restoreActiveCatalog(t)
	for name, read := range map[string]func() ([]byte, map[string][]byte, error){"test catalog": readTestCatalog, "fallback": Fallback} {
		root, files, err := read()
		if err != nil {
			t.Fatal(err)
		}
		type record struct {
			Aliases, GroupIDs, ParentIDs []string
			AuthorID                     string
		}
		var listed struct {
			Parts     []rootPart
			Summaries map[string]map[string]record
		}
		if err := json.Unmarshal(root, &listed); err != nil {
			t.Fatal(err)
		}
		// The terms of what a provider offers: models, with their authors and groups.
		offered, dates := make(map[string]bool), make(map[string]bool)
		var within func(groupIDs []string)
		within = func(groupIDs []string) {
			for _, id := range groupIDs {
				offered["group:"+id] = true
				within(listed.Summaries["groups"][id].ParentIDs)
			}
		}
		deployments := make(map[string]record)
		for _, part := range listed.Parts {
			for _, list := range part.Deployments {
				for modelID := range list.Models {
					model := listed.Summaries["models"][modelID]
					offered["model:"+modelID], offered["author:"+model.AuthorID] = true, true
					within(model.GroupIDs)
				}
				for id := range list.ids() {
					deployments[id] = record{}
				}
				if list.RetirementDate != nil {
					dates[*list.RetirementDate] = true
				}
			}
		}
		listed.Summaries["deployments"] = deployments
		retirements := slices.Sorted(maps.Keys(dates))
		for _, day := range []string{retirements[0], retirements[len(retirements)/2], retirements[len(retirements)-1]} {
			ends, err := time.Parse(time.DateOnly, day)
			if err != nil {
				t.Fatal(err)
			}
			at := ends.Add(36 * time.Hour)
			snap, err := snapshotFromFiles(root, files, Identity{}, at)
			if err != nil {
				t.Fatalf("load the %s after %s: %v", name, day, err)
			}
			active.Store(snap)
			answer := func(field string) error {
				_, err := selectModels(stateAt(at), at, RouteResponses, field, variant{})
				return err
			}
			for kinds, records := range listed.Summaries {
				kind := strings.TrimSuffix(kinds, "s") + ":"
				for id, record := range records {
					for _, selector := range append([]string{id}, record.Aliases...) {
						err := answer(kind + selector)
						if err != nil && strings.Contains(err.Error(), "The catalog has no") {
							t.Errorf("%s after %s: %s%s: %v", name, day, kind, selector, err)
						}
						if kind != "model:" && kind != "author:" && kind != "group:" || offered[kind+id] {
							continue
						}
						if PublicError(err) != modelUnsupported() {
							t.Errorf("%s after %s: %s%s, which nobody offers: %v", name, day, kind, selector, err)
						}
						if err := answer(selector); kind == "model:" && PublicError(err) != modelUnsupported() {
							t.Errorf("%s after %s: %s, which nobody offers: %v", name, day, selector, err)
						}
					}
				}
			}
		}
	}
}

// A route that no deployment uses is one that Stogas does not serve, alone and with its provider.
func TestRouteWithoutDeploymentsIsUnserved(t *testing.T) {
	paths, err := servedPaths(rootSummaries{Routes: map[string]summary{"spare": {ProviderID: "p"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := &snapshot{index: &selectorIndex{paths: paths}}
	for _, selection := range []policy.Selection{{policy.RouteKind: "spare"}, {policy.RouteKind: "spare", policy.ProviderKind: "p"}} {
		if err := snap.unservedSelection(selection, time.Now()); PublicError(err) != modelUnsupported() {
			t.Fatalf("%+v: %v", selection, err)
		}
	}
	if err := snap.unservedSelection(policy.Selection{policy.RouteKind: "spare", policy.ProviderKind: "q"}, time.Now()); err != nil {
		t.Fatalf("a selection of no path: %v", err)
	}
}

// A selection whose paths have all retired or are not served names the day on which the last
// one retired; one whose paths are all not served says so; one with a path that serves gets
// neither.
func TestUnservedSelectionNamesRetirementFirst(t *testing.T) {
	retired, now := "2127-01-15", time.Date(2128, time.January, 1, 0, 0, 0, 0, time.UTC)
	path := func(deployment string, unsupported bool, date *string) servedPath {
		return servedPath{unsupported: unsupported, retirementDate: date, Selection: policy.Selection{
			policy.AuthorKind: "x", policy.RouteKind: "r", policy.ModelKind: "m", policy.DeploymentKind: deployment,
		}}
	}
	for _, test := range []struct {
		paths []servedPath
		want  APIError
	}{
		{[]servedPath{path("b", true, nil), path("a", true, nil)}, modelUnsupported()},
		{[]servedPath{path("a", true, nil), path("c", false, &retired)}, modelRetired(retired)},
		{[]servedPath{path("a", true, nil), path("c", false, &retired), path("d", false, nil)}, APIError{}},
		{[]servedPath{path("a", true, nil), path("d", false, nil)}, APIError{}},
	} {
		snap := &snapshot{index: &selectorIndex{paths: map[string][]servedPath{"m": test.paths}}}
		for _, selection := range []policy.Selection{{policy.ModelKind: "m"}, {policy.AuthorKind: "x"}} {
			if err := snap.unservedSelection(selection, now); PublicError(err) != test.want {
				t.Fatalf("%+v: %v, want %v", test.paths, err, test.want)
			}
		}
		for _, selection := range []policy.Selection{{policy.ModelKind: "other"}, {policy.AuthorKind: "y"}} {
			if err := snap.unservedSelection(selection, now); err != nil {
				t.Fatalf("a selection of no path: %v", err)
			}
		}
	}
}

// A deployment that two routes serve goes on through the one that stays once the other retires,
// as the catalog build dates it, and the release still loads.
func TestDeploymentOutlivesOneOfItsRoutes(t *testing.T) {
	release := testCatalogRelease(t)
	const retiring, staying = "openai-chat-completions", "openai-responses"
	// The build dates the route, and each deployment that only the route serves.
	date := "2127-06-01"
	release.summary("routes", retiring)["retirementDate"] = date
	release.record("routes", retiring)["retirementDate"] = date
	deploymentID := ""
	for _, list := range release.lists() {
		routes := list["routeIds"].([]any)
		if list["retirementDate"] != nil || !slices.Contains(routes, any(retiring)) {
			continue
		}
		for _, ids := range list["models"].(map[string]any) {
			for _, id := range ids.([]any) {
				if slices.Contains(routes, any(staying)) {
					deploymentID = id.(string)
				} else if len(routes) == 1 {
					release.record("deployments", id.(string))["retirementDate"] = date
				}
			}
		}
		if len(routes) == 1 {
			list["retirementDate"] = date
		}
	}
	if deploymentID == "" {
		t.Fatalf("no live deployment is served by both %s and %s", retiring, staying)
	}
	root, files := release.files(t)
	after := time.Date(2127, time.June, 2, 12, 0, 0, 0, time.UTC)
	snap, err := snapshotFromFiles(root, files, Identity{}, after)
	if err != nil {
		t.Fatalf("the release did not load once one route of %s retired: %v", deploymentID, err)
	}
	if _, ok := snap.graph.Routes[retiring]; ok {
		t.Fatalf("retired route %s is still in the graph", retiring)
	}
	route, ok := snap.graph.Routes[staying]
	if !ok || !slices.Contains(snap.index.deployments[snap.graph.Deployments[deploymentID].ModelID][staying], deploymentID) {
		t.Fatalf("%s no longer serves %s", staying, deploymentID)
	}
	if _, ok := snap.deploymentFromCompiledAt(deploymentID, route, after); !ok {
		t.Fatalf("%s does not serve through %s", deploymentID, staying)
	}
}

func TestRoutesServeUntilTheirDateHasEndedEverywhere(t *testing.T) {
	loadTestCatalog(t)
	snap := activeState()
	routes := snap.routes(schemas.OpenAI, RouteResponses)
	if len(routes) == 0 {
		t.Fatal("the OpenAI Responses route is missing")
	}
	route := routes[0]
	now := time.Now()
	deploymentID := ""
	for id, deployment := range snap.graph.Deployments {
		if _, served := deployment.Routes[route.ID]; served && deploymentAvailableAt(deployment, now) {
			deploymentID = id
			break
		}
	}
	if _, ok := snap.deploymentFromCompiledAt(deploymentID, route, now); !ok {
		t.Fatalf("%s did not serve through %s", deploymentID, route.ID)
	}
	// The route's date has ended everywhere two days later.
	route.RetirementDate = new(now.AddDate(0, 0, -2).Format(time.DateOnly))
	if _, ok := snap.deploymentFromCompiledAt(deploymentID, route, now); ok {
		t.Fatalf("%s served through a retired route", deploymentID)
	}
	if servesAt(snap.graph.Deployments[deploymentID], route, now) {
		t.Fatalf("a retired route served %s", deploymentID)
	}
	route.RetirementDate = new(now.AddDate(0, 0, 1).Format(time.DateOnly))
	if _, ok := snap.deploymentFromCompiledAt(deploymentID, route, now); !ok {
		t.Fatal("a route stopped serving before its date")
	}

	deployment := &compiledDeployment{}
	route = compiledRoute{RetirementDate: new("2026-08-01")}
	ends := time.Date(2026, time.August, 2, 12, 0, 0, 0, time.UTC)
	for at, serves := range map[time.Time]bool{
		ends.Add(-time.Nanosecond): true,
		ends:                       false,
	} {
		if servesAt(deployment, route, at) != serves {
			t.Fatalf("at %s, serves = %t", at, !serves)
		}
	}
	if !servesAt(deployment, compiledRoute{}, ends.AddDate(100, 0, 0)) {
		t.Fatal("a route without a retirement date retired")
	}
}

func TestDeploymentsServeUntilTheirDateHasEndedEverywhere(t *testing.T) {
	deployment := &compiledDeployment{RetirementDate: new("2026-08-01")}
	ends := time.Date(2026, time.August, 2, 12, 0, 0, 0, time.UTC)
	for at, available := range map[time.Time]bool{
		time.Date(2026, time.August, 1, 23, 59, 59, 0, time.FixedZone("UTC-12", -12*60*60)): true,
		ends.Add(-time.Nanosecond): true,
		ends:                       false,
		ends.In(time.FixedZone("UTC+14", 14*60*60)): false,
	} {
		if deploymentAvailableAt(deployment, at) != available {
			t.Fatalf("at %s, available = %t", at, !available)
		}
	}
	if !deploymentAvailableAt(&compiledDeployment{}, ends.AddDate(100, 0, 0)) {
		t.Fatal("a deployment without a retirement date retired")
	}
}

func TestNamedFilesCheckWhatARootNames(t *testing.T) {
	name := func(n int) string { return fmt.Sprintf("%0128x", n) }
	part := func(n, size int, through string) string {
		return `{"sha512":"` + name(n) + `","size":` + strconv.Itoa(size) + `,"through":` + through + `}`
	}
	const chains = 4096
	parts := func(count, size int) string {
		listed := make([]string, count)
		for n := range count {
			listed[n] = part(n+1, size, "null")
		}
		return strings.Join(listed, ",")
	}
	rootWithChains := func(parts, chains string) []byte {
		return []byte(`{"schema":"` + catalogSchema + `","parts":[` + parts + `],"chains":` + chains + `}`)
	}
	chainsFile := func(n, size int) string {
		return `{"sha512":"` + name(n) + `","size":` + strconv.Itoa(size) + `}`
	}
	root := func(parts string) []byte { return rootWithChains(parts, chainsFile(chains, 1)) }
	named, err := namedFiles(root(part(1, 1, "null") + "," + part(2, 3, `"2028-02-29"`)))
	if want := (rootFiles{
		Schema: catalogSchema,
		Parts:  []partFile{{File: File{name(1), 1}}, {File: File{name(2), 3}, Through: new("2028-02-29")}},
		Chains: File{name(chains), 1},
	}); err != nil || !reflect.DeepEqual(named, want) {
		t.Fatalf("named %v, want %v: %v", named, want, err)
	}
	const mebibyte = 1024 * 1024
	for problem, test := range map[string]struct {
		root    []byte
		message string
	}{
		"another schema":                      {[]byte(`{"schema":"stogas.catalog.v8","parts":[]}`), "unsupported"},
		"no root":                             {nil, "size is outside"},
		"a large root":                        {append(root(""), bytes.Repeat([]byte(" "), rootSizeLimit)...), "size is outside"},
		"an uppercase digest":                 {root(`{"sha512":"` + strings.Repeat("A", 128) + `","size":1,"through":null}`), "invalid part"},
		"a short digest":                      {root(`{"sha512":"` + strings.Repeat("a", 127) + `","size":1,"through":null}`), "invalid part"},
		"a digest of SHA-256's length":        {root(`{"sha512":"` + strings.Repeat("a", 64) + `","size":1,"through":null}`), "invalid part"},
		"an empty part":                       {root(part(1, 0, "null")), "invalid part"},
		"a large part":                        {root(part(1, mebibyte+1, "null")), "invalid part"},
		"a repeated part":                     {root(part(1, 1, "null") + "," + part(1, 1, "null")), "invalid part"},
		"an impossible date":                  {root(part(1, 1, `"2027-02-29"`)), "invalid part"},
		"a time for a date":                   {root(part(1, 1, `"2027-02-28T00:00:00Z"`)), "invalid part"},
		"a large catalog":                     {root(parts(256, mebibyte)), "exceeds"},
		"no chain hashes":                     {rootWithChains(part(1, 1, "null"), "null"), "invalid file of chain hashes"},
		"a part as the chain hashes":          {rootWithChains(part(1, 1, "null"), chainsFile(1, 1)), "invalid file of chain hashes"},
		"a large file of chain hashes":        {rootWithChains(part(1, 1, "null"), chainsFile(chains, 32*mebibyte+1)), "invalid file of chain hashes"},
		"chain hashes that make it too large": {rootWithChains(parts(240, mebibyte), chainsFile(chains, 16*mebibyte)), "exceeds"},
	} {
		if _, err := namedFiles(test.root); err == nil || !strings.Contains(err.Error(), test.message) {
			t.Fatalf("a root with %s was accepted: %v", problem, err)
		}
	}
}

func TestReleaseRefusesFilesThatDifferFromTheRoot(t *testing.T) {
	const deployment = "azure-gpt-6-luna"
	for problem, test := range map[string]struct {
		change  func(testRelease)
		message string
	}{
		"a model in another part": {func(r testRelease) {
			for id := range r.parts[0]["graph"].(map[string]any)["models"].(map[string]any) {
				r.summary("models", id)["part"] = 1
				return
			}
		}, "places elsewhere"},
		"a missing model": {func(r testRelease) {
			delete(r.records("models", "gpt-6-luna"), "gpt-6-luna")
		}, "holds other records"},
		"a missing deployment": {func(r testRelease) {
			delete(r.records("deployments", deployment), deployment)
		}, "omits deployment " + deployment},
		"a deployment that the root lists beside another part": {func(r testRelease) {
			position, _ := r.list(deployment)
			r.addList((position+1)%2, r.unlist(deployment))
		}, "omits deployment " + deployment},
		"a deployment that the root does not list": {func(r testRelease) {
			r.unlist(deployment)
		}, "holds other records"},
		"a deployment that the root lists twice beside its part": {func(r testRelease) {
			position, _ := r.list(deployment)
			own := r.unlist(deployment)
			r.addList(position, own)
			r.addList(position, own)
		}, "holds other records"},
		"a deployment that two parts hold": {func(r testRelease) {
			// The other part holds the chutes deployment under the ID of the first.
			first, _ := r.list("openai-gpt-5.6-sol")
			position, _ := r.list("chutes-kimi-k3")
			if first == position {
				t.Fatal("one part holds both deployments")
			}
			own := r.unlist("chutes-kimi-k3")
			records := r.parts[position]["graph"].(map[string]any)["deployments"].(map[string]any)
			records["openai-gpt-5.6-sol"] = records["chutes-kimi-k3"]
			delete(records, "chutes-kimi-k3")
			own["models"] = map[string]any{"kimi-k3": []any{"openai-gpt-5.6-sol"}}
			r.addList(position, own)
		}, "lists deployment openai-gpt-5.6-sol twice"},
		"a deployment of another model than the root says": {func(r testRelease) {
			r.record("deployments", deployment)["modelId"] = "gpt-5.6-sol"
		}, "differs from how the root lists it"},
		"a deployment on other routes than the root says": {func(r testRelease) {
			routes := r.record("deployments", deployment)["routes"].(map[string]any)
			for id, route := range routes {
				delete(routes, id)
				routes["openai-responses"] = route
				break
			}
		}, "differs from how the root lists it"},
		"a deployment on more routes than the root says": {func(r testRelease) {
			routes := r.record("deployments", deployment)["routes"].(map[string]any)
			for _, route := range routes {
				routes["openai-responses"] = route
				break
			}
		}, "differs from how the root lists it"},
		"deployments of a model that the root does not summarize": {func(r testRelease) {
			own := r.unlist(unsupportedDeployment)
			own["models"] = map[string]any{"unlisted": []any{unsupportedDeployment}}
			r.addList(len(r.parts)-1, own)
		}, "deployments of model unlisted, which it does not summarize"},
		"deployments on a route that the root does not summarize": {func(r testRelease) {
			own := r.unlist(unsupportedDeployment)
			own["routeIds"] = []any{"unlisted"}
			r.addList(len(r.parts)-1, own)
		}, "deployments on route unlisted, which it does not summarize"},
		"a summary without a part": {func(r testRelease) {
			r.summary("models", "deepseek-v4-flash-0423")["part"] = len(r.parts)
		}, "names no part"},
		"a record that retires after its part": {func(r testRelease) {
			r.setDate(deployment, "2128-03-12")
		}, "retires after its part"},
		"deployments with an impossible date": {func(r testRelease) {
			r.setDate(deployment, "2127-02-29")
		}, "retires after its part"},
		"a record that never retires in a dated part": {func(r testRelease) {
			delete(r.summary("routes", "azure-responses"), "retirementDate")
		}, "retires after its part"},
		"a deployment with another date than the root says": {func(r testRelease) {
			r.record("deployments", deployment)["retirementDate"] = "2128-03-10"
		}, "differs from how the root lists it"},
		"a deployment without the date that the root says": {func(r testRelease) {
			delete(r.record("deployments", deployment), "retirementDate")
		}, "differs from how the root lists it"},
		"a deployment that Stogas serves in other ways than its part": {func(r testRelease) {
			r.record("deployments", deployment)["stogasManaged"] = true
		}, "differ on how Stogas serves it"},
		"a model that shares a name with one that Stogas does not serve": {func(r testRelease) {
			r.summary("models", "gpt-6-luna")["aliases"] = []any{"Kimi_K2.6"}
			r.record("models", "gpt-6-luna")["aliases"] = []any{"Kimi_K2.6"}
		}, "is shared by"},
		"a model whose record alone has such a name": {func(r testRelease) {
			r.record("models", "gpt-6-luna")["aliases"] = []any{"Kimi_K2.6"}
		}, "but Stogas does not serve it"},
		"a deployment served with Stogas's own account where the gateway holds none": {func(r testRelease) {
			// Every record of the part says so, as a build would write it.
			position, _ := r.list(deployment)
			r.root["parts"].([]any)[position].(map[string]any)["stogasManaged"] = true
			for _, record := range r.records("deployments", deployment) {
				record.(map[string]any)["stogasManaged"] = true
			}
		}, "which the gateway does not hold"},
		"Stogas's own account with a prompt cache for each account": {func(r testRelease) {
			record := r.record("deployments", "chutes-kimi-k3")
			handling := maps.Clone(r.part("deployments", "chutes-kimi-k3")["facts"].(map[string]any)["dataHandling"].([]any)[int(record["dataHandling"].(float64))].(map[string]any))
			handling["isolatedPromptCache"] = true
			r.setFact("chutes-kimi-k3", "dataHandling", handling)
		}, "which every customer shares"},
		"Stogas's own account with remote MCP": {func(r testRelease) {
			r.setFact("chutes-kimi-k3", "hostedTools", map[string]any{"mcp": map[string]any{"dataHandling": map[string]any{}, "pricing": map[string]any{}}})
		}, "offers hosted tools on Stogas's own account"},
		"Stogas's own account with web search": {func(r testRelease) {
			r.setFact("chutes-kimi-k3", "hostedTools", map[string]any{"web_search": map[string]any{"dataHandling": map[string]any{}, "pricing": map[string]any{}}})
		}, "offers hosted tools on Stogas's own account"},
		"Stogas's own account with programs": {func(r testRelease) {
			route := r.record("deployments", "chutes-kimi-k3")["routes"].(map[string]any)["chutes-chat-completions-tee"].(map[string]any)
			capabilities := maps.Clone(r.part("deployments", "chutes-kimi-k3")["facts"].(map[string]any)["capabilities"].([]any)[int(route["capabilities"].(float64))].(map[string]any))
			capabilities["programmaticToolCalling"] = true
			r.setFact("chutes-kimi-k3", "capabilities", capabilities)
		}, "runs programs on Stogas's own account"},
		"a fact that its part does not hold": {func(r testRelease) {
			for _, route := range r.record("deployments", deployment)["routes"].(map[string]any) {
				route.(map[string]any)["sampling"] = 9999
			}
		}, "names a fact that its part does not hold"},
		"a deployment that names no price list": {func(r testRelease) {
			delete(r.record("deployments", deployment), "pricing")
		}, "names a fact that its part does not hold"},
		"a deployment that names no data handling": {func(r testRelease) {
			delete(r.record("deployments", deployment), "dataHandling")
		}, "names a fact that its part does not hold"},
		"a route that names no capabilities": {func(r testRelease) {
			for _, route := range r.record("deployments", deployment)["routes"].(map[string]any) {
				delete(route.(map[string]any), "capabilities")
			}
		}, "names a fact that its part does not hold"},
		"a negative position": {func(r testRelease) {
			r.record("deployments", deployment)["pricing"] = -1
		}, "decode catalog part"},
		"a deployment without chain hashes": {func(r testRelease) {
			delete(r.chains["graph"].(map[string]any), deployment)
		}, "invalid chain hash"},
		"a route without a chain hash": {func(r testRelease) {
			clear(r.chains["graph"].(map[string]any)[deployment].(map[string]any))
		}, "invalid chain hash"},
		"chain hashes that change when the root lists no state": {func(r testRelease) {
			r.chains["schedule"] = []any{map[string]any{"start": "2027-01-01T00:00:00Z", "graph": map[string]any{}}}
		}, "does not list"},
		"another schema of chain hashes": {func(r testRelease) {
			r.chains["schema"] = "stogas.catalog.chains.v8"
		}, "unsupported"},
		"an unknown member of the chain hashes": {func(r testRelease) {
			r.chains["notes"] = ""
		}, "unknown"},
		"a change that the root does not list": {func(r testRelease) {
			r.parts[0]["schedule"] = []any{map[string]any{"start": "2027-01-01T00:00:00Z", "graph": map[string]any{}}}
		}, "does not list"},
		"a change of a deployment that its part does not hold": {func(r testRelease) {
			const start = "2130-01-01T00:00:00Z"
			position, _ := r.list(deployment)
			record := maps.Clone(r.record("deployments", deployment))
			r.root["schedule"] = append(r.root["schedule"].([]any), map[string]any{"start": start, "summaries": map[string]any{}})
			part := r.parts[position]
			part["schedule"] = append(part["schedule"].([]any), map[string]any{
				"start": start, "graph": map[string]any{"deployments": map[string]any{"unlisted": record}},
			})
		}, "changes deployment unlisted, which it does not hold"},
		"another part schema": {func(r testRelease) {
			r.parts[1]["schema"] = "stogas.catalog.part.v8"
		}, "unsupported"},
		"a removed record field": {func(r testRelease) {
			r.record("deployments", deployment)["derivedFrom"] = []any{}
		}, "unknown"},
		"an unknown root member": {func(r testRelease) {
			r.root["archive"] = nil
		}, "unknown"},
		"a part holding authors": {func(r testRelease) {
			r.parts[0]["graph"].(map[string]any)["authors"] = map[string]any{}
		}, "unknown"},
	} {
		t.Run(problem, func(t *testing.T) {
			release := testCatalogRelease(t)
			test.change(release)
			root, files := release.files(t)
			if _, err := snapshotFromFiles(root, files, Identity{}, time.Time{}); err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("error = %v, want %q", err, test.message)
			}
		})
	}

	release := testCatalogRelease(t)
	root, files := release.files(t)
	if _, err := snapshotFromFiles(root, files, Identity{}, time.Time{}); err != nil {
		t.Fatalf("the rewritten test catalog was refused: %v", err)
	}
	chains := release.root["chains"].(map[string]any)["sha512"].(string)
	withoutChains := maps.Clone(files)
	delete(withoutChains, chains)
	if _, err := snapshotFromFiles(root, withoutChains, Identity{}, time.Time{}); err == nil || !strings.Contains(err.Error(), "chain hashes is missing") {
		t.Fatalf("a release without its chain hashes loaded: %v", err)
	}
	for problem, change := range map[string]func(map[string][]byte){
		"a changed file": func(files map[string][]byte) {
			for name, data := range files {
				files[name] = append(bytes.Clone(data[:len(data)-1]), ' ')
				return
			}
		},
		"a file that the root does not name": func(files map[string][]byte) {
			files[strings.Repeat("0", 128)] = []byte(`{}`)
		},
	} {
		changed := maps.Clone(files)
		change(changed)
		if _, err := snapshotFromFiles(root, changed, Identity{}, time.Time{}); err == nil || !strings.Contains(err.Error(), "the root") {
			t.Fatalf("a release with %s loaded: %v", problem, err)
		}
	}
	if _, err := snapshotFromFiles(root, files, Identity{Sequence: 1, Digest: "sha512:" + strings.Repeat("0", 128)}, time.Time{}); err == nil ||
		!strings.Contains(err.Error(), "does not match the signed release") {
		t.Fatalf("a root under another digest loaded: %v", err)
	}
}

func TestActiveCatalogServesTheRootWithItsRelease(t *testing.T) {
	prior := active.Load()
	t.Cleanup(func() { active.Store(prior) })
	root, files := testFiles(t)
	identity := Identity{Sequence: 7, Digest: "sha512:" + hexDigest(root)}
	if err := InstallApproved(root, files, identity, time.Now()); err != nil {
		t.Fatal(err)
	}
	served, ok := ActiveCatalog()
	if !ok {
		t.Fatal("the active catalog is unavailable")
	}
	text, err := served.Text()
	if err != nil || len(text) != served.Size() || hexDigest(text) != served.Tag() {
		t.Fatalf("the served root is %d bytes with digest %s, want %d and %s: %v", len(text), hexDigest(text), served.Size(), served.Tag(), err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(text, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(root, &want); err != nil {
		t.Fatal(err)
	}
	want["digest"], want["sequence"] = identity.Digest, float64(identity.Sequence)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("the served root differs from the root with its release")
	}
	for name, data := range files {
		file, ok := ActiveFile(name)
		if text, err := file.Text(); !ok || err != nil || !bytes.Equal(text, data) || file.Tag() != name {
			t.Fatalf("file %s is not served: %v", name, err)
		}
	}
	if _, ok := ActiveFile(strings.Repeat("0", 128)); ok {
		t.Fatal("a file that the release did not come with was served")
	}
}
