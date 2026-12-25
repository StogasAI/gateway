package catalog

import (
	"bytes"
	"crypto/sha512"
	"embed"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/awsname"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	catalogSchema       = "stogas.catalog.v1"
	catalogPartSchema   = "stogas.catalog.part.v1"
	catalogChainsSchema = "stogas.catalog.chains.v1"
	// Evidence approves a release by the digest of its root, and the root names each file by
	// digest and size. The build refuses a larger root, part, file of chain hashes or catalog, so
	// the gateway refuses one before it downloads it.
	rootSizeLimit     = 16 * 1024 * 1024
	partSizeLimit     = 1024 * 1024
	chainsSizeLimit   = 32 * 1024 * 1024
	catalogSizeLimit  = 256 * 1024 * 1024
	maxAliasesPerNode = 8
)

// compiledRouteContracts pins each route that the gateway serves: its provider, the provider's API
// there, the client APIs that the gateway accepts on it, and those among them that it serves only
// through the translation between Chat Completions and Responses (bridge.go). Core converts the
// rest to the provider's API. OpenAI's Chat Completions route translates Responses for the search
// models, which OpenAI's Responses API refuses.
var compiledRouteContracts = map[string]struct {
	providerID string
	api        string
	accepted   []string
	translated []string
}{
	"anthropic-messages": {
		providerID: "anthropic",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"azure-anthropic-messages": {
		providerID: "azure",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"azure-chat-completions": {
		providerID: "azure",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"azure-responses": {
		providerID: "azure",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"aws-bedrock-mantle-messages": {
		providerID: "aws",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"aws-bedrock-mantle-chat-completions": {
		providerID: "aws",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"aws-bedrock-mantle-responses": {
		providerID: "aws",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"aws-bedrock-mantle-openai-responses": {
		providerID: "aws",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"aws-bedrock-runtime-messages": {
		providerID: "aws",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"aws-bedrock-runtime-chat-completions": {
		providerID: "aws",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"aws-bedrock-runtime-responses": {
		providerID: "aws",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"aws-bedrock-runtime-openai-responses": {
		providerID: "aws",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"aws-claude-platform-messages": {
		providerID: "aws",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"chutes-chat-completions-tee": {
		providerID: "chutes",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"chutes-chat-completions": {
		providerID: "chutes",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	routeGoogleAIStudioGenerateContent: {
		providerID: "google-ai-studio",
		api:        "generate_content",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"google-cloud-agent-platform-chat-completions": {
		providerID: "google-cloud",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"google-cloud-agent-platform-generate-content": {
		providerID: "google-cloud",
		api:        "generate_content",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"google-cloud-agent-platform-messages": {
		providerID: "google-cloud",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"google-cloud-agent-platform-meta-responses": {
		providerID: "google-cloud",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"google-cloud-agent-platform-openai-responses": {
		providerID: "google-cloud",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
	"google-cloud-anthropic-managed-messages": {
		providerID: "google-cloud",
		api:        "messages",
		accepted:   []string{"chat_completions", "responses", "messages"},
	},
	"openai-chat-completions": {
		providerID: "openai",
		api:        "chat_completions",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"responses"},
	},
	"openai-responses": {
		providerID: "openai",
		api:        "responses",
		accepted:   []string{"chat_completions", "responses"},
		translated: []string{"chat_completions"},
	},
}

const (
	meterAnthropicWebSearchCalls = "anthropic_web_search_calls"
	// MeterGoogleSearchCalls counts the searches that Grounding with Google Search runs for a
	// request, which Google bills each.
	MeterGoogleSearchCalls = "google_search_calls"
	// MeterGoogleEnterpriseWebSearchCalls counts the searches that Web Grounding for Enterprise
	// runs for a request, which Google bills each.
	MeterGoogleEnterpriseWebSearchCalls = "google_enterprise_web_search_calls"
	// MeterGoogleMapsCalls counts the queries that Grounding with Google Maps runs for a request, which
	// Google bills each.
	MeterGoogleMapsCalls = "google_maps_calls"
	// MeterGoogleVertexAISearchCalls counts the requests that Gemini grounds with a data store of
	// Agent Search, which Google bills each.
	MeterGoogleVertexAISearchCalls                        = "google_vertex_ai_search_calls"
	meterOpenAIChatCompletionSearchModelCalls             = "openai_chat_completion_search_model_calls"
	meterOpenAIChatCompletionSearchPreviewModelCalls      = "openai_chat_completion_search_preview_model_calls"
	meterOpenAIResponsesWebSearchCalls                    = "openai_responses_web_search_calls"
	meterOpenAIResponsesWebSearchPreviewCalls             = "openai_responses_web_search_preview_calls"
	meterOpenAIResponsesWebSearchPreviewNonReasoningCalls = "openai_responses_web_search_preview_non_reasoning_calls"
	meterOpenAIResponsesFileSearchCalls                   = "openai_responses_file_search_calls"
	ratePerThousandSearchContextHighCalls                 = "per_1k_search_context_high_calls"
	ratePerThousandSearchContextLowCalls                  = "per_1k_search_context_low_calls"
	ratePerThousandSearchContextMediumCalls               = "per_1k_search_context_medium_calls"
)

var tokenPricingMeters = map[string]bool{
	billing.MeterInputTokens:              true,
	billing.MeterCachedInputTokens:        true,
	billing.MeterCacheWriteInputTokens:    true,
	billing.MeterCacheWrite5mInputTokens:  true,
	billing.MeterCacheWrite1hInputTokens:  true,
	billing.MeterCacheWrite12hInputTokens: true,
	billing.MeterOutputTokens:             true,
	billing.MeterReasoningTokens:          true,
}

var callPricingMeters = map[string]bool{
	meterAnthropicWebSearchCalls:                          true,
	MeterGoogleSearchCalls:                                true,
	MeterGoogleEnterpriseWebSearchCalls:                   true,
	MeterGoogleMapsCalls:                                  true,
	MeterGoogleVertexAISearchCalls:                        true,
	meterOpenAIChatCompletionSearchModelCalls:             true,
	meterOpenAIResponsesWebSearchCalls:                    true,
	meterOpenAIResponsesWebSearchPreviewCalls:             true,
	meterOpenAIResponsesWebSearchPreviewNonReasoningCalls: true,
	meterOpenAIResponsesFileSearchCalls:                   true,
}

// The fallback is a build's root and every file that it names.
//
//go:embed fallback
var fallbackFiles embed.FS

// Fallback returns the build that the gateway embeds: its root and every file that it names, by
// SHA-512 in hex.
func Fallback() ([]byte, map[string][]byte, error) {
	files, err := fs.Sub(fallbackFiles, "fallback")
	if err != nil {
		return nil, nil, err
	}
	return ReadBuild(files)
}

// ReadBuild reads a build's root and every file that it names, by SHA-512 in hex, from the files
// that the catalog's build writes.
func ReadBuild(build fs.FS) ([]byte, map[string][]byte, error) {
	root, err := fs.ReadFile(build, "catalog.json")
	if err != nil {
		return nil, nil, fmt.Errorf("read catalog root: %w", err)
	}
	named, err := namedFiles(root)
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string][]byte, len(named.Parts)+1)
	for _, file := range named.all() {
		if files[file.SHA512], err = fs.ReadFile(build, "catalog.parts/"+file.SHA512+".json"); err != nil {
			return nil, nil, fmt.Errorf("read catalog file: %w", err)
		}
	}
	return root, files, nil
}

// loadSnapshot reads the fallback with every record, so that no date can stop a gateway from
// starting; requests still refuse each record once it retires.
func loadSnapshot() (*snapshot, error) {
	root, files, err := Fallback()
	if err != nil {
		return nil, err
	}
	return snapshotFromFiles(root, files, Identity{}, time.Time{})
}

// File names a file of a release by the SHA-512, in hex, and size of its bytes.
type File struct {
	SHA512 string `json:"sha512"`
	Size   int64  `json:"size"`
}

// partFile names a part, with the latest date that one of its records retires, or none while one
// of them never does, and how Stogas serves its records; the gateway never reads a part of
// records that Stogas does not serve.
type partFile struct {
	File
	Through *string `json:"through"`
	Serving
}

// rootFiles are the files that a root names: its parts and its file of chain hashes.
type rootFiles struct {
	Schema string     `json:"schema"`
	Parts  []partFile `json:"parts"`
	Chains File       `json:"chains"`
}

// all lists every file.
func (f rootFiles) all() []File {
	files := make([]File, 0, len(f.Parts)+1)
	for _, part := range f.Parts {
		files = append(files, part.File)
	}
	return append(files, f.Chains)
}

// namedFiles reads the files that a root names, after checking the root's size and schema, each
// file's name and size, each part's date, and the size of the root with every file.
func namedFiles(root []byte) (rootFiles, error) {
	if len(root) == 0 || len(root) > rootSizeLimit {
		return rootFiles{}, errors.New("catalog root size is outside the accepted range")
	}
	var named rootFiles
	if err := json.Unmarshal(root, &named); err != nil {
		return rootFiles{}, fmt.Errorf("decode catalog root: %w", err)
	}
	if named.Schema != catalogSchema {
		return rootFiles{}, fmt.Errorf("catalog schema %q is unsupported", named.Schema)
	}
	seen := make(map[string]bool, len(named.Parts)+1)
	total := int64(len(root))
	valid := func(file File, limit int64) bool {
		decoded, err := hex.DecodeString(file.SHA512)
		if err != nil || len(decoded) != sha512.Size || hex.EncodeToString(decoded) != file.SHA512 ||
			seen[file.SHA512] || file.Size < 1 || file.Size > limit {
			return false
		}
		seen[file.SHA512] = true
		total += file.Size
		return true
	}
	for _, part := range named.Parts {
		if !valid(part.File, partSizeLimit) || part.Through != nil && !validDate(*part.Through) {
			return rootFiles{}, errors.New("catalog root names an invalid part")
		}
	}
	if !valid(named.Chains, chainsSizeLimit) {
		return rootFiles{}, errors.New("catalog root names an invalid file of chain hashes")
	}
	if total > catalogSizeLimit {
		return rootFiles{}, errors.New("catalog exceeds the accepted size")
	}
	return named, nil
}

// FilesInEffect lists the files of a root that the gateway reads at an instant: the chain hashes,
// and each part that holds records that Stogas serves, not all of which retire by then.
func FilesInEffect(root []byte, at time.Time) ([]File, error) {
	named, err := namedFiles(root)
	if err != nil {
		return nil, err
	}
	named.Parts = slices.DeleteFunc(named.Parts, func(part partFile) bool { return !part.inEffect(at) })
	return named.all(), nil
}

// inEffect says whether the gateway reads a part at an instant.
func (f partFile) inEffect(at time.Time) bool {
	return f.Serves() && !retiredAt(f.Through, at)
}

// retiredAt says whether a record that retires on a date, or never when there is none, has
// retired at an instant.
func retiredAt(date *string, at time.Time) bool {
	return date != nil && *date <= endedDay(at)
}

// endedDay is the last date that has ended everywhere on Earth at an instant, which each date
// does at 12:00 UTC on the next day. A provider that names a date can mean its start or its end
// in any time zone, so the gateway never stops a record before the provider does.
func endedDay(at time.Time) string {
	return at.Add(-36 * time.Hour).UTC().Format(time.DateOnly)
}

// snapshotFromFiles reads a release at an instant from its root and files, which holds some of
// the files that the root names, by SHA-512 in hex, including each one in effect then. The
// snapshot serves the files that it was given.
func snapshotFromFiles(root []byte, files map[string][]byte, identity Identity, at time.Time) (*snapshot, error) {
	named, err := namedFiles(root)
	if err != nil {
		return nil, err
	}
	if digest := "sha512:" + hexDigest(root); identity.Digest == "" {
		identity.Digest = digest
	} else if identity.Digest != digest {
		return nil, errors.New("catalog root digest does not match the signed release")
	}
	given := 0
	for _, file := range named.all() {
		data, ok := files[file.SHA512]
		if !ok {
			continue
		}
		if int64(len(data)) != file.Size || hexDigest(data) != file.SHA512 {
			return nil, errors.New("catalog file differs from the root")
		}
		given++
	}
	if given != len(files) {
		return nil, errors.New("catalog file is not in the root")
	}
	compiled, err := assemble(root, named, files, at)
	if err != nil {
		return nil, err
	}
	base, err := snapshotFromCompiled(compiled)
	if err != nil {
		return nil, err
	}
	served := newDocument(servedRoot(root, identity))
	documents := fileDocuments(files)
	for _, state := range base.states() {
		state.identity, state.served, state.files = identity, served, documents
	}
	return base, nil
}

func hexDigest(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// assemble reads a release at an instant: the authors and providers that the root holds whole,
// and the records of the parts in effect then that have not retired, of which each model has a
// deployment, with their changes in each dated state. Each selector of a deployment, model, group
// or route that has retired keeps the day that it retired, and every path that the root
// summarizes keeps the day that it stops serving.
func assemble(rootData []byte, named rootFiles, files map[string][]byte, at time.Time) (compiledCatalog, error) {
	var root catalogRoot
	if err := decodeStrict(rootData, &root); err != nil {
		return compiledCatalog{}, fmt.Errorf("decode catalog root: %w", err)
	}
	parts := named.Parts
	summaries := root.Summaries
	kinds := []struct {
		name      string
		summaries map[string]summary
	}{{"model", summaries.Models}, {"route", summaries.Routes}, {"deployment", summaries.Deployments}}
	// A part's date bounds the dates of its records, so a part that leaves holds no record that
	// still serves.
	records := make([]int, len(parts))
	for _, kind := range kinds {
		for id, summary := range kind.summaries {
			if summary.Part < 0 || summary.Part >= len(parts) {
				return compiledCatalog{}, fmt.Errorf("%s %s names no part of the root", kind.name, id)
			}
			date, through := summary.RetirementDate, parts[summary.Part].Through
			if (date != nil && !validDate(*date)) || (through != nil && (date == nil || *date > *through)) {
				return compiledCatalog{}, fmt.Errorf("%s %s retires after its part", kind.name, id)
			}
			records[summary.Part]++
		}
	}
	graph := compiledGraph{
		Authors:     summaries.Authors,
		Deployments: make(map[string]*compiledDeployment),
		Models:      make(map[string]compiledModel),
		Providers:   summaries.Providers,
		Routes:      make(map[string]compiledRoute),
	}
	starts := make(map[string]int, len(root.Schedule))
	for position, entry := range root.Schedule {
		starts[entry.Start] = position
	}
	changes := make([]compiledGraph, len(root.Schedule))
	for index, file := range parts {
		if !file.inEffect(at) {
			continue
		}
		data, ok := files[file.SHA512]
		if !ok {
			return compiledCatalog{}, fmt.Errorf("catalog part %d is in effect but missing", index)
		}
		var part catalogPart
		if err := decodeStrict(data, &part); err != nil {
			return compiledCatalog{}, fmt.Errorf("decode catalog part %d: %w", index, err)
		}
		if part.Schema != catalogPartSchema {
			return compiledCatalog{}, fmt.Errorf("catalog part schema %q is unsupported", part.Schema)
		}
		// Each record in the part, and each of its changes, belongs to a summary that places it
		// here, and Stogas serves each deployment in the ways that the part says.
		read := func(changed partGraph) (map[string]*compiledDeployment, error) {
			for _, kind := range []struct {
				name string
				ids  iter.Seq[string]
				in   map[string]summary
			}{
				{"model", maps.Keys(changed.Models), summaries.Models},
				{"route", maps.Keys(changed.Routes), summaries.Routes},
				{"deployment", maps.Keys(changed.Deployments), summaries.Deployments},
			} {
				for id := range kind.ids {
					if summary, ok := kind.in[id]; !ok || summary.Part != index {
						return nil, fmt.Errorf("catalog part %d holds %s %s that the root places elsewhere", index, kind.name, id)
					}
				}
			}
			for id, deployment := range changed.Deployments {
				if deployment.Serving != file.Serving {
					return nil, fmt.Errorf("deployment %s and its part differ on how Stogas serves it", id)
				}
			}
			if err := inAncestorGroups(changed.Models, summaries.Groups); err != nil {
				return nil, err
			}
			return part.Facts.deployments(changed.Deployments)
		}
		deployments, err := read(part.Graph)
		if err != nil {
			return compiledCatalog{}, err
		}
		if len(part.Graph.Models)+len(part.Graph.Routes)+len(part.Graph.Deployments) != records[index] {
			return compiledCatalog{}, fmt.Errorf("catalog part %d omits a record", index)
		}
		for id, deployment := range deployments {
			if !equalDates(deployment.RetirementDate, summaries.Deployments[id].RetirementDate) {
				return compiledCatalog{}, fmt.Errorf("deployment %s retires on another date than its summary", id)
			}
		}
		maps.Copy(graph.Models, part.Graph.Models)
		maps.Copy(graph.Routes, part.Graph.Routes)
		maps.Copy(graph.Deployments, deployments)
		for _, entry := range part.Schedule {
			position, ok := starts[entry.Start]
			if !ok {
				return compiledCatalog{}, fmt.Errorf("catalog part %d changes records from %s, which the root does not list", index, entry.Start)
			}
			deployments, err := read(entry.Graph)
			if err != nil {
				return compiledCatalog{}, err
			}
			changed := &changes[position]
			changed.Models = merged(changed.Models, entry.Graph.Models)
			changed.Routes = merged(changed.Routes, entry.Graph.Routes)
			changed.Deployments = merged(changed.Deployments, deployments)
		}
	}
	chains, err := readChains(files[named.Chains.SHA512], starts)
	if err != nil {
		return compiledCatalog{}, err
	}
	retired := make(map[string]string)
	for id, summary := range summaries.Deployments {
		if retiredAt(summary.RetirementDate, at) {
			delete(graph.Deployments, id)
			retired[id] = *summary.RetirementDate
		}
	}
	retiredRoutes := make(map[string]bool)
	for id, summary := range summaries.Routes {
		if retiredAt(summary.RetirementDate, at) {
			delete(graph.Routes, id)
			retiredRoutes[id] = true
			retired[routeSelector(id)] = *summary.RetirementDate
		}
	}
	// The build dates a deployment by its last route, so one that another route serves goes on
	// through that route. It drops the routes that retired, as do its dated changes.
	for _, deployments := range append([]map[string]*compiledDeployment{graph.Deployments}, changedDeployments(changes)...) {
		for _, deployment := range deployments {
			maps.DeleteFunc(deployment.Routes, func(id string, _ compiledDeploymentRoute) bool { return retiredRoutes[id] })
		}
	}
	// Each selector of a deployment, route, model or group that Stogas does not serve is kept,
	// unless it has retired, which a request learns first.
	unsupported := make(map[string]bool)
	unserved := func(selector string, supported bool) {
		if _, gone := retired[selector]; !gone && !supported {
			unsupported[selector] = true
		}
	}
	// A record that Stogas does not serve sits in a part that the gateway never reads.
	for id, summary := range summaries.Deployments {
		unserved(id, parts[summary.Part].Serves())
	}
	for id, summary := range summaries.Routes {
		unserved(routeSelector(id), parts[summary.Part].Serves())
	}
	paths, err := servedPaths(summaries, parts)
	if err != nil {
		return compiledCatalog{}, err
	}
	// A model serves through its paths, and a group through those of its models.
	served := make(map[string][]servedPath)
	for id, model := range summaries.Models {
		for _, selector := range append([]string{id}, model.Aliases...) {
			served[selector] = paths[id]
		}
		for _, groupID := range paths[id][0].Groups {
			served[groupSelector(groupID)] = append(served[groupSelector(groupID)], paths[id]...)
		}
	}
	for selector, named := range served {
		if date, gone := withdrawn(slices.Values(named), at); date != "" {
			retired[selector] = date
		} else if gone {
			unsupported[selector] = true
		}
	}
	// Groups are a namespace of their own.
	groupNames := make(selectorRegistry)
	for id := range summaries.Groups {
		if err := groupNames.add(id, "group:"+id); err != nil {
			return compiledCatalog{}, err
		}
	}
	// A model serves only through a deployment.
	deployed := make(map[string]bool, len(graph.Models))
	for _, deployment := range graph.Deployments {
		deployed[deployment.ModelID] = true
	}
	maps.DeleteFunc(graph.Models, func(id string, _ compiledModel) bool { return !deployed[id] })
	schedule := make([]scheduleEntry, len(root.Schedule))
	for position, entry := range root.Schedule {
		start, err := time.Parse(time.RFC3339, entry.Start)
		if err != nil {
			return compiledCatalog{}, fmt.Errorf("catalog schedule entry %d has an invalid start", position)
		}
		changed := changes[position]
		schedule[position] = scheduleEntry{Start: start, Graph: compiledGraph{
			Authors:     entry.Summaries.Authors,
			Deployments: inGraph(changed.Deployments, graph.Deployments),
			Models:      inGraph(changed.Models, graph.Models),
			Providers:   entry.Summaries.Providers,
			Routes:      inGraph(changed.Routes, graph.Routes),
		}, Chains: inGraph(chains.changes[position], graph.Deployments)}
	}
	locations := make(map[string][]string, len(root.Locations))
	for id, node := range root.Locations {
		locations[id] = node.ParentIDs
	}
	return compiledCatalog{
		Locations: locations, Companies: root.Companies, Graph: graph, Chains: inGraph(chains.base, graph.Deployments),
		Schedule: schedule, Retired: retired, Unsupported: unsupported, Paths: paths,
	}, nil
}

// releaseChains are the chain hashes of a release: those of its graph, and those that change in
// each dated state that the root lists, in its order.
type releaseChains struct {
	base    chainHashes
	changes []chainHashes
}

// readChains reads a release's file of chain hashes. starts holds the position of each dated
// state by when it starts.
func readChains(data []byte, starts map[string]int) (releaseChains, error) {
	if data == nil {
		return releaseChains{}, errors.New("catalog file of chain hashes is missing")
	}
	var file catalogChains
	if err := decodeStrict(data, &file); err != nil {
		return releaseChains{}, fmt.Errorf("decode catalog chain hashes: %w", err)
	}
	if file.Schema != catalogChainsSchema {
		return releaseChains{}, fmt.Errorf("catalog chains schema %q is unsupported", file.Schema)
	}
	chains := releaseChains{base: file.Graph, changes: make([]chainHashes, len(starts))}
	for _, entry := range file.Schedule {
		position, ok := starts[entry.Start]
		if !ok {
			return releaseChains{}, fmt.Errorf("catalog chain hashes change from %s, which the root does not list", entry.Start)
		}
		chains.changes[position] = entry.Graph
	}
	return chains, nil
}

// servedPaths lists, for each model, every deployment of the root through each of its routes,
// current or retired, so that a request learns the day on which what it names stopped serving,
// whether that was before the release loaded or after. A model that no deployment uses has one
// path, and the routes that none uses stand under no model.
func servedPaths(summaries rootSummaries, parts []partFile) (map[string][]servedPath, error) {
	models := make(map[string]compiledModel, len(summaries.Models))
	for id, model := range summaries.Models {
		models[id] = compiledModel{GroupIDs: model.GroupIDs}
	}
	if err := inAncestorGroups(models, summaries.Groups); err != nil {
		return nil, err
	}
	paths := make(map[string][]servedPath, len(summaries.Models))
	reached := make(map[string]bool, len(summaries.Routes))
	for deploymentID, deployment := range summaries.Deployments {
		model, ok := summaries.Models[deployment.ModelID]
		if !ok {
			return nil, fmt.Errorf("deployment %s names model %s, which the root does not summarize", deploymentID, deployment.ModelID)
		}
		for _, routeID := range deployment.RouteIDs {
			route, ok := summaries.Routes[routeID]
			if !ok {
				return nil, fmt.Errorf("deployment %s names route %s, which the root does not summarize", deploymentID, routeID)
			}
			date := deployment.RetirementDate
			if route.RetirementDate != nil && (date == nil || *route.RetirementDate < *date) {
				date = route.RetirementDate
			}
			reached[routeID] = true
			paths[deployment.ModelID] = append(paths[deployment.ModelID], servedPath{
				Path: policy.Path{Groups: models[deployment.ModelID].GroupIDs, Selection: policy.Selection{
					policy.AuthorKind: model.AuthorID, policy.ProviderKind: route.ProviderID, policy.RouteKind: routeID,
					policy.ModelKind: deployment.ModelID, policy.DeploymentKind: deploymentID,
				}},
				retirementDate: date, unsupported: !parts[deployment.Part].Serves(),
			})
		}
	}
	for id, model := range summaries.Models {
		if len(paths[id]) == 0 {
			paths[id] = []servedPath{{unsupported: true, Path: policy.Path{
				Groups: models[id].GroupIDs, Selection: policy.Selection{policy.AuthorKind: model.AuthorID, policy.ModelKind: id},
			}}}
		}
	}
	for id, route := range summaries.Routes {
		if !reached[id] {
			paths[""] = append(paths[""], servedPath{unsupported: true, Path: policy.Path{
				Selection: policy.Selection{policy.ProviderKind: route.ProviderID, policy.RouteKind: id},
			}})
		}
	}
	return paths, nil
}

// withdrawn says why no path of some serves at a time: the last day on which one of them retired
// or, when none has, no date, since Stogas serves none. It is false while a path serves.
func withdrawn(paths iter.Seq[servedPath], at time.Time) (date string, gone bool) {
	for path := range paths {
		switch {
		case retiredAt(path.retirementDate, at):
			date = max(date, *path.retirementDate)
		case !path.unsupported:
			return "", false
		}
		gone = true
	}
	return date, gone
}

// routeSelector is the key of a retired route among retired selectors, apart from the models,
// their aliases and the deployments, which share one namespace.
func routeSelector(id string) string {
	return "route:" + id
}

// groupSelector is the key of a group among retired selectors, as routeSelector is a route's.
func groupSelector(id string) string {
	return "group:" + id
}

// inAncestorGroups puts each model in every group that contains a group that it names, so that
// each of those groups selects it. Its groups are in order.
func inAncestorGroups(models map[string]compiledModel, groups map[string]groupSummary) error {
	for id, model := range models {
		in := make(map[string]bool, len(model.GroupIDs))
		for pending := slices.Clone(model.GroupIDs); len(pending) > 0; {
			groupID := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			group, ok := groups[groupID]
			if !ok {
				return fmt.Errorf("model %s is in unknown group %s", id, groupID)
			}
			if !in[groupID] {
				in[groupID] = true
				pending = append(pending, group.ParentIDs...)
			}
		}
		model.GroupIDs = slices.AppendSeq(make([]string, 0, len(in)), maps.Keys(in))
		slices.Sort(model.GroupIDs)
		models[id] = model
	}
	return nil
}

// merged adds a part's changes of one kind to a dated state's.
func merged[T any](state, part map[string]T) map[string]T {
	if state == nil {
		return part
	}
	maps.Copy(state, part)
	return state
}

// changedDeployments lists the deployments that each dated change holds.
func changedDeployments(changes []compiledGraph) []map[string]*compiledDeployment {
	deployments := make([]map[string]*compiledDeployment, len(changes))
	for position, changed := range changes {
		deployments[position] = changed.Deployments
	}
	return deployments
}

// inGraph keeps the changes to the records that the graph holds.
func inGraph[T, U any](changes map[string]T, graph map[string]U) map[string]T {
	maps.DeleteFunc(changes, func(id string, _ T) bool {
		_, ok := graph[id]
		return !ok
	})
	return changes
}

func equalDates(left, right *string) bool {
	return (left == nil) == (right == nil) && (left == nil || *left == *right)
}

// servedRoot is a root as readers fetch it: the identity of its release, then the root's own
// members, which follow its opening brace.
func servedRoot(root []byte, identity Identity) []byte {
	header, _ := json.Marshal(identity)
	members := bytes.TrimLeft(root, " \t\r\n")[1:]
	return slices.Concat(header[:len(header)-1], []byte{','}, members)
}

// validateRetired checks that each selector that retired has the day it retired, and that no
// request can reach it in the graph: no route, group, or model, alias or deployment, matches it
// as the model field matches IDs.
func validateRetired(retired map[string]string, base *snapshot) error {
	for selector, date := range retired {
		if base.live(selector) || !validDate(date) {
			return fmt.Errorf("retired selector %s is invalid", selector)
		}
	}
	return nil
}

// validateUnsupported checks that no request can reach a selector that Stogas does not serve in
// the graph, as validateRetired does for those that retired.
func validateUnsupported(unsupported map[string]bool, base *snapshot) error {
	for selector := range unsupported {
		if base.live(selector) {
			return fmt.Errorf("selector %s is in the graph, but Stogas does not serve it", selector)
		}
	}
	return nil
}

// live says whether a selector matches a route, a group, or a model, alias or deployment, of the
// graph as the model field matches IDs.
func (base *snapshot) live(selector string) bool {
	var live bool
	if route, ok := strings.CutPrefix(selector, routeSelector("")); ok {
		_, live = base.index.routes[normalizedID(route)]
	} else if group, ok := strings.CutPrefix(selector, groupSelector("")); ok {
		_, live = base.index.groups[normalizedID(group)]
	} else {
		_, live = base.index.names[normalizedID(selector)]
	}
	return live
}

// valueChecks remembers the result of each check of a single value, because a release repeats most
// of its values across many records.
type valueChecks struct {
	// fields holds, for each policy field, whether it can have a value.
	fields map[string]map[string]bool
	rates  map[string]bool
}

func newValueChecks() *valueChecks {
	return &valueChecks{fields: make(map[string]map[string]bool), rates: make(map[string]bool)}
}

// field returns the first of some values that a policy field cannot have, or false when it can have
// each one.
func (c *valueChecks) field(path string, values []string) (string, bool) {
	known, ok := c.fields[path]
	if !ok {
		known = make(map[string]bool)
		c.fields[path] = known
	}
	for _, value := range values {
		valid, checked := known[value]
		if !checked {
			valid = policy.ValidFieldValue(path, value)
			known[value] = valid
		}
		if !valid {
			return value, true
		}
	}
	return "", false
}

// rate reports whether a price is an exact amount of dollars.
func (c *valueChecks) rate(price string) bool {
	valid, checked := c.rates[price]
	if !checked {
		_, valid = billing.ParseRate(price)
		c.rates[price] = valid
	}
	return valid
}

// snapshotFromCompiled validates a release's base state and each dated state, and indexes them
// for requests.
func snapshotFromCompiled(catalog compiledCatalog) (*snapshot, error) {
	places, err := location.Read(catalog.Locations)
	if err != nil {
		return nil, err
	}
	for id, company := range catalog.Companies {
		if country := company.HeadquarteredCountry; id == HostingUnknown || !places.Country(country) {
			return nil, fmt.Errorf("company %s is invalid or headquartered in %q, which is not a country of the catalog", id, country)
		}
	}
	checks := newValueChecks()
	base, err := stateFromGraph(catalog.Graph, places, catalog.Companies, checks)
	if err != nil {
		return nil, err
	}
	base.chains = catalog.Chains
	for id, deployment := range base.graph.Deployments {
		if !base.chains.hashed(id, deployment) {
			return nil, fmt.Errorf("deployment %s has an invalid chain hash on a route", id)
		}
	}
	if err := validateRetired(catalog.Retired, base); err != nil {
		return nil, err
	}
	if err := validateUnsupported(catalog.Unsupported, base); err != nil {
		return nil, err
	}
	before := base
	for index, entry := range catalog.Schedule {
		if entry.Start.IsZero() || (index > 0 && !entry.Start.After(catalog.Schedule[index-1].Start)) {
			return nil, fmt.Errorf("catalog schedule entry %d does not start after the entry before it", index)
		}
		state, err := before.datedState(entry.Graph, checks)
		if err != nil {
			return nil, fmt.Errorf("catalog state from %s: %w", entry.Start.Format(time.RFC3339), err)
		}
		state.chains = overlay(before.chains, entry.Chains)
		for id := range entry.Chains {
			if !state.chains.hashed(id, base.graph.Deployments[id]) {
				return nil, fmt.Errorf("deployment %s has an invalid chain hash on a route from %s", id, entry.Start.Format(time.RFC3339))
			}
		}
		base.schedule = append(base.schedule, datedState{start: entry.Start, state: state})
		before = state
	}
	base.index.retired = normalizedRetired(catalog.Retired)
	base.index.unsupported = normalizedRetired(catalog.Unsupported)
	base.index.paths = catalog.Paths
	return base, nil
}

// states lists a base state and each dated state that follows it.
func (base *snapshot) states() []*snapshot {
	states := []*snapshot{base}
	for _, entry := range base.schedule {
		states = append(states, entry.state)
	}
	return states
}

// stateFromGraph validates the base catalog state and indexes it for requests.
func stateFromGraph(graph compiledGraph, places *location.Places, companies map[string]company, checks *valueChecks) (*snapshot, error) {
	groupOptions(graph.Providers)
	priceRoutes(graph.Deployments)
	if err := validateCompiledGraph(graph, checks); err != nil {
		return nil, err
	}
	if err := validateLocations(graph, places); err != nil {
		return nil, err
	}
	if err := validateCompanies(graph, companies); err != nil {
		return nil, err
	}
	modelSelectors := make(map[string]string)
	for modelID, model := range graph.Models {
		modelSelectors[modelID] = modelID
		for _, alias := range model.Aliases {
			modelSelectors[alias] = modelID
		}
	}
	nameRoutes(graph.Routes)
	state := &snapshot{graph: graph, modelSelectors: modelSelectors, index: newSelectorIndex(graph), policyResults: sync.OnceValue(policy.NewCatalogResults), places: places, companies: companies}
	if err := validatePolicyVocabulary(state, graph, checks); err != nil {
		return nil, err
	}
	return state, nil
}

// datedState returns the state that a schedule entry makes of the state before it. The entry keeps
// every ID, alias and link, so the state shares the selectors of the one before, and the checks
// across nodes that it passed still hold; only the nodes that the entry changes, and the
// deployments that read them, need checking again.
func (before *snapshot) datedState(entry compiledGraph, checks *valueChecks) (*snapshot, error) {
	groupOptions(entry.Providers)
	priceRoutes(entry.Deployments)
	nameRoutes(entry.Routes)
	graph, err := scheduledGraph(before.graph, entry)
	if err != nil {
		return nil, err
	}
	if err := validateScheduledNodes(graph, entry, checks); err != nil {
		return nil, err
	}
	if err := validateLocations(entry, before.places); err != nil {
		return nil, err
	}
	if err := validateCompanies(entry, before.companies); err != nil {
		return nil, err
	}
	state := &snapshot{graph: graph, modelSelectors: before.modelSelectors, index: before.index, policyResults: sync.OnceValue(policy.NewCatalogResults), places: before.places, companies: before.companies}
	if err := validatePolicyVocabulary(state, entry, checks); err != nil {
		return nil, err
	}
	return state, nil
}

// priceRoutes gives each route of each deployment the prices of every meter that the deployment
// bills there: its own, which hold on all its routes, and the call meters of the hosted tools
// that the route runs for it.
func priceRoutes(deployments map[string]*compiledDeployment) {
	for _, deployment := range deployments {
		for routeID, route := range deployment.Routes {
			route.Pricing = deployment.Pricing
			tools := Pricing{}
			for _, offer := range route.HostedTools {
				maps.Copy(tools, offer.Pricing)
			}
			if len(tools) > 0 {
				maps.Copy(tools, deployment.Pricing)
				route.Pricing = tools
			}
			deployment.Routes[routeID] = route
		}
	}
}

// nameRoutes gives each route its ID.
func nameRoutes(routes map[string]compiledRoute) {
	for routeID, route := range routes {
		route.ID = routeID
		routes[routeID] = route
	}
}

// scheduledGraph returns a graph with an entry's nodes in place of its own. An entry changes facts
// about nodes; it never adds one or changes an ID, alias or link.
func scheduledGraph(before, entry compiledGraph) (compiledGraph, error) {
	for id, author := range entry.Authors {
		if current, ok := before.Authors[id]; !ok || !slices.Equal(author.Aliases, current.Aliases) {
			return compiledGraph{}, fmt.Errorf("a dated state adds author %s or changes its names", id)
		}
	}
	for id, provider := range entry.Providers {
		if current, ok := before.Providers[id]; !ok || !slices.Equal(provider.Aliases, current.Aliases) ||
			!sameOptionNames(provider, current) {
			return compiledGraph{}, fmt.Errorf("a dated state adds provider %s or changes its names", id)
		}
	}
	for id, model := range entry.Models {
		current, ok := before.Models[id]
		if !ok || !slices.Equal(model.Aliases, current.Aliases) ||
			model.AuthorID != current.AuthorID || !slices.Equal(model.GroupIDs, current.GroupIDs) {
			return compiledGraph{}, fmt.Errorf("a dated state adds model %s or changes its names or links", id)
		}
	}
	for id, route := range entry.Routes {
		if current, ok := before.Routes[id]; !ok || route.ProviderID != current.ProviderID {
			return compiledGraph{}, fmt.Errorf("a dated state adds route %s or changes its provider", id)
		}
	}
	for id, deployment := range entry.Deployments {
		current, ok := before.Deployments[id]
		if !ok || deployment.ModelID != current.ModelID || !sameKeys(deployment.Routes, current.Routes) {
			return compiledGraph{}, fmt.Errorf("a dated state adds deployment %s or changes its links", id)
		}
	}
	return compiledGraph{
		Authors:     overlay(before.Authors, entry.Authors),
		Deployments: overlay(before.Deployments, entry.Deployments),
		Models:      overlay(before.Models, entry.Models),
		Providers:   overlay(before.Providers, entry.Providers),
		Routes:      overlay(before.Routes, entry.Routes),
	}, nil
}

// validateScheduledNodes checks a dated state's changed nodes and each deployment that reads a
// changed model or route.
func validateScheduledNodes(graph, entry compiledGraph, checks *valueChecks) error {
	for providerID, provider := range entry.Providers {
		if err := validateAccountOptions(providerID, provider); err != nil {
			return err
		}
	}
	for modelID, model := range entry.Models {
		if err := validateCompiledModel(modelID, model); err != nil {
			return err
		}
	}
	for routeID, route := range entry.Routes {
		if err := validateCompiledRoute(graph, routeID, route); err != nil {
			return err
		}
	}
	changed := entry.Deployments
	if len(entry.Providers)+len(entry.Models)+len(entry.Routes) > 0 {
		changed = make(map[string]*compiledDeployment)
		for deploymentID, deployment := range graph.Deployments {
			_, listed := entry.Deployments[deploymentID]
			_, modelChanged := entry.Models[deployment.ModelID]
			providerChanged := false
			for routeID := range deployment.Routes {
				_, ok := entry.Providers[graph.Routes[routeID].ProviderID]
				providerChanged = providerChanged || ok
			}
			if listed || modelChanged || providerChanged || hasAnyKey(deployment.Routes, entry.Routes) {
				changed[deploymentID] = deployment
			}
		}
	}
	for deploymentID, deployment := range changed {
		if err := validateCompiledDeployment(graph, make(selectorRegistry), checks, deploymentID, deployment); err != nil {
			return err
		}
	}
	return nil
}

func overlay[T any](base, entry map[string]T) map[string]T {
	if len(entry) == 0 {
		return base
	}
	merged := maps.Clone(base)
	maps.Copy(merged, entry)
	return merged
}

// hashed says whether each route of a deployment has the hash of its chain.
func (c chainHashes) hashed(id string, deployment *compiledDeployment) bool {
	for routeID := range deployment.Routes {
		if !validSHA512Digest(c[id][routeID]) {
			return false
		}
	}
	return true
}

func validSHA512Digest(value string) bool {
	if !strings.HasPrefix(value, "sha512:") || len(value) != len("sha512:")+sha512.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha512:"))
	return err == nil
}

func validateCompiledGraph(graph compiledGraph, checks *valueChecks) error {
	if len(graph.Authors) == 0 ||
		len(graph.Models) == 0 ||
		len(graph.Providers) == 0 ||
		len(graph.Routes) == 0 ||
		len(graph.Deployments) == 0 {
		return fmt.Errorf("compiled catalog is missing required graph nodes")
	}
	if err := validateCompiledAuthors(graph); err != nil {
		return err
	}
	if err := validateCompiledProviders(graph); err != nil {
		return err
	}
	// A request that sends auto names no model, so no model or deployment takes that name.
	selectors := selectorRegistry{policy.AutoModel: "any model"}
	if err := validateCompiledModels(graph, selectors); err != nil {
		return err
	}
	if err := validateCompiledRoutes(graph); err != nil {
		return err
	}
	return validateCompiledDeployments(graph, selectors, checks)
}

// selectorRegistry holds the owner of each selector of one namespace by its normalized form,
// since the model field matches IDs that way. Selectors that differ only by case, dots or
// underscores must name the same node.
type selectorRegistry map[string]string

func (selectors selectorRegistry) add(selector, owner string) error {
	if selector == "" || strings.ContainsAny(selector, "/: \t\r\n") {
		return fmt.Errorf("selector %q is not canonical", selector)
	}
	normalized := normalizedID(selector)
	if existing := selectors[normalized]; existing != "" && existing != owner {
		return fmt.Errorf("selector %s is shared by %s and %s", selector, existing, owner)
	}
	selectors[normalized] = owner
	return nil
}

func validateCompiledAuthors(graph compiledGraph) error {
	authorQualifiers := make(map[string]string)
	for authorID, author := range graph.Authors {
		if err := validateQualifierAliases(authorQualifiers, "author", authorID, author.Aliases); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledProviders(graph compiledGraph) error {
	providerQualifiers := make(map[string]string)
	for providerID, provider := range graph.Providers {
		if err := validateQualifierAliases(providerQualifiers, "provider", providerID, provider.Aliases); err != nil {
			return err
		}
		if err := validateAccountOptions(providerID, provider); err != nil {
			return err
		}
	}
	return nil
}

// validateCompiledModels registers the models, by ID and alias, among selectors, which also hold
// the deployments. Groups are a namespace apart, so an alias may share a group's ID.
func validateCompiledModels(graph compiledGraph, selectors selectorRegistry) error {
	groups := make(selectorRegistry)
	for modelID, model := range graph.Models {
		if len(model.Aliases) > maxAliasesPerNode {
			return fmt.Errorf("model %s has too many aliases", modelID)
		}
		if _, ok := graph.Authors[model.AuthorID]; !ok {
			return fmt.Errorf("model %s references unknown author %s", modelID, model.AuthorID)
		}
		if err := validateCompiledModel(modelID, model); err != nil {
			return err
		}
		if err := selectors.add(modelID, "model:"+modelID); err != nil {
			return err
		}
		for _, alias := range model.Aliases {
			if err := selectors.add(alias, "model:"+modelID); err != nil {
				return err
			}
		}
		for _, groupID := range model.GroupIDs {
			if err := groups.add(groupID, "group:"+groupID); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCompiledModel(modelID string, model compiledModel) error {
	// Policies sort on release dates and /v1/models shows them, so every model needs one.
	if !validDate(model.ReleaseDate) {
		return fmt.Errorf("model %s has an invalid releaseDate", modelID)
	}
	return validateModelReasoning(modelID, model)
}

func validateCompiledRoutes(graph compiledGraph) error {
	routeQualifiers := make(map[string]string)
	for routeID, route := range graph.Routes {
		if err := validateQualifierAliases(routeQualifiers, "route", routeID, nil); err != nil {
			return err
		}
		if err := validateCompiledRoute(graph, routeID, route); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledRoute(graph compiledGraph, routeID string, route compiledRoute) error {
	contract, allowed := compiledRouteContracts[routeID]
	if !allowed ||
		route.ProviderID != contract.providerID ||
		route.Interface != contract.api ||
		!listsAcceptedInterfaces(route.AcceptedInterfaces, contract.accepted) {
		return fmt.Errorf("route %s is not a compiled gateway transport contract", routeID)
	}
	if _, ok := graph.Providers[route.ProviderID]; !ok {
		return fmt.Errorf("route %s references unknown provider %s", routeID, route.ProviderID)
	}
	if err := validateDocumentFormats(route.DocumentFormats); err != nil {
		return fmt.Errorf("route %s: %w", routeID, err)
	}
	if route.RetirementDate != nil && !validDate(*route.RetirementDate) {
		return fmt.Errorf("route %s has an invalid retirementDate", routeID)
	}
	return nil
}

func validateCompiledDeployments(graph compiledGraph, selectors selectorRegistry, checks *valueChecks) error {
	for deploymentID, deployment := range graph.Deployments {
		if err := validateCompiledDeployment(graph, selectors, checks, deploymentID, deployment); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledDeployment(graph compiledGraph, selectors selectorRegistry, checks *valueChecks, deploymentID string, deployment *compiledDeployment) error {
	model, ok := graph.Models[deployment.ModelID]
	if !ok {
		return fmt.Errorf("deployment %s references unknown model %s", deploymentID, deployment.ModelID)
	}
	if deployment.Upstream.Model == "" ||
		deployment.ContextWindowTokens <= 0 ||
		deployment.MaxInputTokens <= 0 ||
		deployment.MaxInputTokens > deployment.ContextWindowTokens ||
		deployment.MaxOutputTokens <= 0 ||
		deployment.MaxOutputTokens > deployment.ContextWindowTokens {
		return fmt.Errorf("deployment %s is not executable", deploymentID)
	}
	if !uniqueNonEmpty(deployment.OutputModalities) {
		return fmt.Errorf("deployment %s has invalid modalities", deploymentID)
	}
	if deployment.RetirementDate != nil && !validDate(*deployment.RetirementDate) {
		return fmt.Errorf("deployment %s has an invalid retirementDate", deploymentID)
	}
	if err := selectors.add(deploymentID, "deployment:"+deploymentID); err != nil {
		return err
	}
	providerID, err := validateDeploymentRoutes(graph, deploymentID, deployment)
	if err != nil {
		return err
	}
	// The gateway holds Stogas's own account only with Chutes.
	if deployment.StogasManaged && providerID != string(ProviderChutes) {
		return fmt.Errorf("deployment %s is served with Stogas's own %s account, which the gateway does not hold", deploymentID, providerID)
	}
	for _, routeID := range sortedRouteIDs(deployment) {
		route := deployment.Routes[routeID]
		owner := "deployment " + deploymentID + " route " + routeID
		// Every customer on Stogas's own account shares its prompt cache. A deployment that is also
		// served with customers' own accounts would need the fact for each kind of credential.
		if deployment.StogasManaged && route.DataHandling.IsolatedPromptCache {
			return fmt.Errorf("%s isolates the prompt cache of Stogas's own account, which every customer shares", owner)
		}
		// Stogas's own account runs no hosted tool. Without the client's cap a hold covers ten calls
		// and the provider gets no cap, so more calls would cost Stogas; a remote MCP server decides
		// how large each result is; and no reply prices OpenAI's images or Google's Maps queries.
		// Each tool there would need a cap that the gateway sends and a price for what it adds.
		if len(route.HostedTools) > 0 && deployment.StogasManaged {
			return fmt.Errorf("%s offers hosted tools on Stogas's own account", owner)
		}
		if !uniqueNonEmpty(route.InputModalities) {
			return fmt.Errorf("%s has invalid modalities", owner)
		}
		if err := validateDocumentFormats(route.DocumentFormats); err != nil {
			return fmt.Errorf("%s: %w", owner, err)
		}
		if formats := graph.Routes[routeID].DocumentFormats; !sortedIn(route.DocumentFormats.MediaTypes, formats.MediaTypes) ||
			!sortedIn(route.DocumentFormats.Extensions, formats.Extensions) {
			return fmt.Errorf("%s reads a document format that its route does not", owner)
		}
		if err := validateDeploymentDataHandling(owner, route.DataHandling); err != nil {
			return err
		}
		if err := validateReachingOptions(owner, deployment.RequiredAccountOptions, routeID, route, graph.Providers[providerID], deployment.Hosting); err != nil {
			return err
		}
		if err := validateDeploymentPricing(owner, providerID, deployment.ModelID, route, checks); err != nil {
			return err
		}
		wire := toolWireOpenAI
		switch {
		case UsesClaudeWire(schemas.ModelProvider(providerID), deployment.ModelID):
			wire = toolWireClaude
		case compiledRouteContracts[routeID].api == "generate_content":
			wire = toolWireGemini
		}
		if err := validateHostedTools(owner, wire, route, deployment.Pricing); err != nil {
			return err
		}
		if err := validateReasoningEfforts(owner, route.ReasoningEfforts); err != nil {
			return err
		}
	}
	// The provider's selector rules build on the route facts checked above.
	if err := validateDeploymentUpstreamSelector(deploymentID, providerID, graph.Providers[providerID].CompanyID, deployment); err != nil {
		return err
	}
	if err := validateReasoningConfiguration(deploymentID, providerID, model.AuthorID, deployment, graph); err != nil {
		return err
	}
	return validateDeploymentReasoningInheritance(deploymentID, model, deployment)
}

// validateDeploymentRoutes returns the provider of a deployment whose routes belong to one
// provider and serve different interfaces without the translation, so each interface has one
// route that takes it so.
func validateDeploymentRoutes(graph compiledGraph, deploymentID string, deployment *compiledDeployment) (string, error) {
	providerID := ""
	interfaces := make(map[string]bool)
	for _, routeID := range sortedRouteIDs(deployment) {
		route, ok := graph.Routes[routeID]
		if !ok {
			return "", fmt.Errorf("deployment %s references unknown route %s", deploymentID, routeID)
		}
		if providerID != "" && route.ProviderID != providerID {
			return "", fmt.Errorf("deployment %s spans multiple providers", deploymentID)
		}
		providerID = route.ProviderID
		for _, name := range ownInterfaces(routeID, route) {
			if interfaces[name] {
				return "", fmt.Errorf("deployment %s serves %s on more than one route", deploymentID, name)
			}
			interfaces[name] = true
		}
	}
	if providerID == "" {
		return "", fmt.Errorf("deployment %s has no route", deploymentID)
	}
	return providerID, nil
}

// ownInterfaces returns the interfaces that a route accepts without the translation between Chat
// Completions and Responses.
func ownInterfaces(routeID string, route compiledRoute) []string {
	translated := compiledRouteContracts[routeID].translated
	return slices.DeleteFunc(slices.Clone(route.AcceptedInterfaces), func(name string) bool {
		return slices.Contains(translated, name)
	})
}

func sortedRouteIDs(deployment *compiledDeployment) []string {
	return slices.Sorted(maps.Keys(deployment.Routes))
}

// validateDeploymentUpstreamSelector checks what selects a deployment at its provider. company is
// the provider's own, which runs a model that names no other hosting.
func validateDeploymentUpstreamSelector(deploymentID, providerID, company string, deployment *compiledDeployment) error {
	selector, hosting := deployment.Upstream, deployment.Hosting
	if hosting == "" {
		return fmt.Errorf("deployment %s has no hosting", deploymentID)
	}
	// The provider's company and the hosting receive every request, so sharedWith lists only other
	// companies, once each and in order.
	for routeID, route := range deployment.Routes {
		shared := route.DataHandling.SharedWith
		if shared == nil || !slices.IsSorted(shared) || len(slices.Compact(slices.Clone(shared))) != len(shared) ||
			slices.Contains(shared, company) || slices.Contains(shared, hosting) {
			return fmt.Errorf("deployment %s route %s has an invalid list of companies that requests are shared with", deploymentID, routeID)
		}
	}
	for routeID := range deployment.Routes {
		if _, offered := offeredTiers(schemas.ModelProvider(providerID), selector.ModelFormat, routeID)[selector.ServiceTier]; !offered {
			return fmt.Errorf("deployment %s has a service tier that route %s does not offer", deploymentID, routeID)
		}
	}
	switch providerID {
	case "openai":
		if selector.ChuteID != "" || selector.GPUCount != nil || selector.InferenceGeo != "" || selector.Regions != nil ||
			hosting != company || selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
			return fmt.Errorf("deployment %s has an invalid OpenAI upstream selector", deploymentID)
		}
	case "anthropic":
		if selector.ChuteID != "" || selector.GPUCount != nil || selector.ReasoningMode != "" || selector.Regions != nil ||
			hosting != company || selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
			return fmt.Errorf("deployment %s has an invalid Anthropic upstream selector", deploymentID)
		}
	case "google-ai-studio":
		if selector.ChuteID != "" || selector.GPUCount != nil || selector.InferenceGeo != "" || selector.ReasoningMode != "" || selector.Regions != nil ||
			hosting != company || selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
			return fmt.Errorf("deployment %s has an invalid Google AI Studio upstream selector", deploymentID)
		}
	case "chutes":
		return validateChutesUpstreamSelector(deploymentID, company, deployment)
	case "azure":
		return validateAzureUpstreamSelector(deploymentID, deployment)
	case "aws", "google-cloud":
		return validateCloudSelector(deploymentID, providerID, company, deployment)
	default:
		return fmt.Errorf("deployment %s uses unsupported provider %s", deploymentID, providerID)
	}
	return nil
}

// validateChutesUpstreamSelector checks a Chutes deployment's selector on each route. An end-to-end
// encrypted route runs on Chutes, selected by its chute and GPU count. A standard route is hosted
// by an operator that Chutes does not name, and has no GPU count.
func validateChutesUpstreamSelector(deploymentID, company string, deployment *compiledDeployment) error {
	selector := deployment.Upstream
	if selector.ChuteID == "" || selector.InferenceGeo != "" || selector.Regions != nil || selector.ReasoningMode != "" ||
		selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
		return fmt.Errorf("deployment %s has an invalid Chutes upstream selector", deploymentID)
	}
	gpuCounted := selector.GPUCount != nil && *selector.GPUCount >= 1 && *selector.GPUCount <= 8
	for routeID, route := range deployment.Routes {
		// The gateway picks the encrypted path from endToEndEncrypted alone, so a Chutes route
		// that claims a TEE must be encrypted end to end, and a Standard route names no operator.
		valid := route.DataHandling.TEE == route.DataHandling.EndToEndEncrypted
		if route.DataHandling.EndToEndEncrypted {
			valid = valid && gpuCounted && deployment.Hosting == company
		} else {
			valid = valid && selector.GPUCount == nil && deployment.Hosting == HostingUnknown
		}
		if !valid {
			return fmt.Errorf("deployment %s has an invalid Chutes upstream selector on route %s", deploymentID, routeID)
		}
	}
	return nil
}

func validateAzureUpstreamSelector(deploymentID string, deployment *compiledDeployment) error {
	selector := deployment.Upstream
	if selector.ChuteID != "" || selector.GPUCount != nil || selector.InferenceGeo != "" || selector.Regions != nil ||
		selector.ModelFormat == "" || strings.TrimSpace(selector.ModelVersion) == "" ||
		selector.DeploymentType == "" {
		return fmt.Errorf("deployment %s has an invalid Azure upstream selector", deploymentID)
	}
	// Core sends the Anthropic wire format when the catalog model ID names Claude, so only the
	// Anthropic Messages route can serve those models.
	anthropicWire := schemas.IsAnthropicModel(deployment.ModelID)
	for routeID := range deployment.Routes {
		if (routeID == "azure-anthropic-messages") != anthropicWire {
			return fmt.Errorf("deployment %s has an invalid Azure protocol route", deploymentID)
		}
	}
	return nil
}

// cloudRoutes are the routes of AWS and Google Cloud, with whether Anthropic runs the model there,
// behind the cloud's sign-in and billing, in place of the cloud's own company, and whether the
// route serves Claude, over Anthropic's Messages API, or other models: Gemini in its own format on
// Google Cloud, and the rest in OpenAI's, on Chat Completions or, for OpenAI's GPT models on both
// clouds, Meta's Muse models on Google Cloud, and Grok and Gemma on Bedrock, on Responses. Each
// product has its own endpoint and sign-in.
var cloudRoutes = map[string]struct{ anthropicRuns, claude bool }{
	"aws-bedrock-mantle-chat-completions":          {anthropicRuns: false, claude: false},
	"aws-bedrock-mantle-messages":                  {anthropicRuns: false, claude: true},
	"aws-bedrock-mantle-openai-responses":          {anthropicRuns: false, claude: false},
	"aws-bedrock-mantle-responses":                 {anthropicRuns: false, claude: false},
	"aws-bedrock-runtime-chat-completions":         {anthropicRuns: false, claude: false},
	"aws-bedrock-runtime-messages":                 {anthropicRuns: false, claude: true},
	"aws-bedrock-runtime-openai-responses":         {anthropicRuns: false, claude: false},
	"aws-bedrock-runtime-responses":                {anthropicRuns: false, claude: false},
	"aws-claude-platform-messages":                 {anthropicRuns: true, claude: true},
	"google-cloud-agent-platform-chat-completions": {anthropicRuns: false, claude: false},
	"google-cloud-agent-platform-generate-content": {anthropicRuns: false, claude: false},
	"google-cloud-agent-platform-messages":         {anthropicRuns: false, claude: true},
	"google-cloud-agent-platform-meta-responses":   {anthropicRuns: false, claude: false},
	"google-cloud-agent-platform-openai-responses": {anthropicRuns: false, claude: false},
	"google-cloud-anthropic-managed-messages":      {anthropicRuns: true, claude: true},
}

// BedrockSourceRegions are, for each geography of Bedrock's inference profiles but global, the
// source Regions whose profile keeps every destination in the place that the catalog names for
// that geography. Another source can add its own Region: Canada (Central) adds Canada to the US
// profile, and London adds the United Kingdom to the EU profile.
var BedrockSourceRegions = map[string]map[string]bool{
	"us": {"us-east-1": true, "us-east-2": true, "us-west-1": true, "us-west-2": true},
	"eu": {
		"eu-central-1": true, "eu-north-1": true, "eu-south-1": true, "eu-south-2": true,
		"eu-west-1": true, "eu-west-3": true,
	},
	"jp": {"ap-northeast-1": true, "ap-northeast-3": true},
	"au": {"ap-southeast-2": true, "ap-southeast-4": true},
	"in": {"ap-south-1": true, "ap-south-2": true},
	"ca": {"ca-central-1": true, "ca-west-1": true},
}

// googleRegionPattern matches the name of a single Google Cloud region, such as us-east5.
var googleRegionPattern = regexp.MustCompile(`^[a-z]+-[a-z]+[1-9][0-9]?$`)

// GoogleRegion reports whether a location names a single Google Cloud region rather than the
// global endpoint or a multi-region.
func GoogleRegion(location string) bool {
	return googleRegionPattern.MatchString(location)
}

// validateCloudSelector checks a deployment on AWS or Google Cloud. inferenceGeo is the geography
// of Bedrock's inference profile, Google's endpoint location, which Google's own deployments name
// as global, a multi-region or a single region, or Anthropic's inference geography, which is
// global or us, and which Anthropic's models before Claude 4.6 do not take. A Bedrock deployment
// that keeps each request in its Region names no profile and lists those Regions, each a source
// Region of its geography, or the one Region that it names in place of a geography. bedrock-mantle
// has no profiles, so each deployment there lists its Regions.
func validateCloudSelector(deploymentID, providerID, company string, deployment *compiledDeployment) error {
	selector, hosting := deployment.Upstream, deployment.Hosting
	if hosting != company && hosting != CompanyAnthropic {
		return fmt.Errorf("deployment %s has a hosting that %s does not sell", deploymentID, providerID)
	}
	bedrock := providerID == string(ProviderAWS) && hosting == company
	claude := schemas.IsAnthropicModel(deployment.ModelID)
	sources := BedrockSourceRegions[selector.InferenceGeo]
	if selector.Regions != nil && awsname.Region(selector.InferenceGeo) {
		sources = map[string]bool{selector.InferenceGeo: true}
	}
	geo := selector.InferenceGeo == "global" || selector.InferenceGeo == "us" ||
		selector.InferenceGeo == "" && hosting == CompanyAnthropic ||
		(selector.InferenceGeo == "eu" || GoogleRegion(selector.InferenceGeo)) && providerID == string(ProviderGoogleCloud) && hosting == company ||
		bedrock && sources != nil
	if !geo || selector.ChuteID != "" || selector.GPUCount != nil || selector.ReasoningMode != "" ||
		selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
		return fmt.Errorf("deployment %s has an invalid %s upstream selector", deploymentID, providerID)
	}
	// Bedrock serves other deployments through inference profiles, whose IDs name the geography
	// and then the model, whose own ID starts with anthropic for Claude.
	profile := selector.InferenceGeo + "."
	if claude {
		profile += "anthropic."
	}
	switch {
	case selector.Regions != nil:
		valid := bedrock && len(selector.Regions) > 0 && !strings.HasPrefix(selector.Model, selector.InferenceGeo+".")
		for index, region := range selector.Regions {
			valid = valid && sources[region] && !slices.Contains(selector.Regions[:index], region)
		}
		if !valid {
			return fmt.Errorf("deployment %s has an invalid list of Bedrock Regions", deploymentID)
		}
	case bedrock && !strings.HasPrefix(selector.Model, profile):
		return fmt.Errorf("deployment %s must name the %s inference profile of its model", deploymentID, selector.InferenceGeo)
	}
	for routeID := range deployment.Routes {
		route, ok := cloudRoutes[routeID]
		if !ok || route.anthropicRuns != (hosting == CompanyAnthropic) || route.claude != claude ||
			bedrockRoutes[routeID].mantle && selector.Regions == nil {
			return fmt.Errorf("deployment %s cannot use route %s", deploymentID, routeID)
		}
	}
	return nil
}

// validateCompanies checks that a graph names only the catalog's companies: each author and
// provider names one and repeats its headquarters, and each deployment's hosting, and each
// company that its requests, an account option's or a hosted tool's content are shared with, is
// one of them or unknown. An author whose company no source names has unknown for both.
func validateCompanies(graph compiledGraph, companies map[string]company) error {
	owned := func(owner, companyID, country string) error {
		if listed, ok := companies[companyID]; !ok || listed.HeadquarteredCountry != country {
			return fmt.Errorf("%s names company %q, which the catalog does not list with its headquarters", owner, companyID)
		}
		return nil
	}
	for id, author := range graph.Authors {
		if author.CompanyID == HostingUnknown && author.HeadquarteredCountry == HostingUnknown {
			continue
		}
		if err := owned("author "+id, author.CompanyID, author.HeadquarteredCountry); err != nil {
			return err
		}
	}
	for id, provider := range graph.Providers {
		if err := owned("provider "+id, provider.CompanyID, provider.HeadquarteredCountry); err != nil {
			return err
		}
	}
	listed := func(ids ...string) bool {
		for _, id := range ids {
			if _, ok := companies[id]; !ok && id != HostingUnknown {
				return false
			}
		}
		return true
	}
	for id, provider := range graph.Providers {
		for _, option := range provider.AccountOptions {
			if !listed(option.DataHandling.SharedWith...) {
				return fmt.Errorf("provider %s account option %s shares requests with a company that the catalog does not list", id, option.ID)
			}
		}
	}
	for deploymentID, deployment := range graph.Deployments {
		if !listed(deployment.Hosting) {
			return fmt.Errorf("deployment %s names a hosting that the catalog does not list", deploymentID)
		}
		for routeID, route := range deployment.Routes {
			if !listed(route.DataHandling.SharedWith...) {
				return fmt.Errorf("deployment %s route %s shares requests with a company that the catalog does not list", deploymentID, routeID)
			}
			for tool, offer := range route.HostedTools {
				shared := offer.DataHandling.SharedWith
				if !listed(shared...) || !slices.IsSorted(shared) || len(slices.Compact(slices.Clone(shared))) != len(shared) {
					return fmt.Errorf("deployment %s route %s has an invalid list of companies that %s shares content with", deploymentID, routeID, tool)
				}
			}
		}
	}
	return nil
}

// validateLocations checks that a graph names only the catalog's places: each deployment's data
// handling, and each of its hosted tools', names one of them or unknown, or none for the
// deployment's storage. A headquarters is a country of the catalog, which snapshotFromCompiled
// checks for each company and validateCompanies holds to the company's.
func validateLocations(graph compiledGraph, places *location.Places) error {
	for deploymentID, deployment := range graph.Deployments {
		for routeID, route := range deployment.Routes {
			if !places.Valid(route.DataHandling.ProcessingLocation, false) || !places.Valid(route.DataHandling.StorageLocation, true) {
				return fmt.Errorf("deployment %s route %s names a location that the catalog does not list", deploymentID, routeID)
			}
			// A tool's own locations join the deployment's, so none, which joins to nothing, is
			// left out rather than written.
			for tool, offer := range route.HostedTools {
				effect := offer.DataHandling
				if effect.ProcessingLocation != "" && !places.Valid(effect.ProcessingLocation, false) ||
					effect.StorageLocation != "" && !places.Valid(effect.StorageLocation, false) {
					return fmt.Errorf("deployment %s route %s has %s data handling in a location that the catalog does not list", deploymentID, routeID, tool)
				}
			}
		}
	}
	return nil
}

// certificationsInOrder accepts a list of known certifications in the catalog's order, each once.
func certificationsInOrder(ids []string) bool {
	previous := -1
	for _, id := range ids {
		rank := slices.Index(policy.Certifications, id)
		if rank <= previous {
			return false
		}
		previous = rank
	}
	return true
}

func validateDeploymentDataHandling(owner string, handling DataHandling) error {
	if handling.Certifications == nil || !certificationsInOrder(handling.Certifications) {
		return fmt.Errorf("%s has an invalid list of certifications", owner)
	}
	if handling.TEEVerified && !handling.TEE {
		return fmt.Errorf("%s verifies a TEE that is not enabled", owner)
	}
	if handling.EndToEndEncrypted && !handling.TEE {
		return fmt.Errorf("%s is end to end encrypted without a TEE", owner)
	}
	if handling.ZeroDataRetention &&
		(handling.StorageLocation != "none" || handling.RetentionDays == nil || *handling.RetentionDays != 0 ||
			handling.TrainingUse == nil || *handling.TrainingUse) {
		return fmt.Errorf("%s has contradictory zero data retention", owner)
	}
	if handling.TrainingUse != nil && *handling.TrainingUse && handling.RetentionDays != nil && *handling.RetentionDays == 0 {
		return fmt.Errorf("%s trains on content that it does not keep", owner)
	}
	if handling.StorageLocation == "none" && (handling.RetentionDays == nil || *handling.RetentionDays != 0) {
		return fmt.Errorf("%s keeps content without a storage location", owner)
	}
	return nil
}

// allIn reports whether every value is one of allowed.
func allIn(values, allowed []string) bool {
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return false
		}
	}
	return true
}

// sortedIn reports whether every value of a sorted list is in another sorted list.
func sortedIn(values, allowed []string) bool {
	for _, value := range values {
		for len(allowed) > 0 && allowed[0] < value {
			allowed = allowed[1:]
		}
		if len(allowed) == 0 || allowed[0] != value {
			return false
		}
	}
	return true
}

// uniqueNonEmpty accepts a list with at least one value and no repeats. The policy vocabulary
// pass checks the values themselves.
func uniqueNonEmpty(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if seen[value] {
			return false
		}
		seen[value] = true
	}
	return len(seen) > 0
}

func validateDeploymentPricing(owner, providerID, modelID string, route compiledDeploymentRoute, checks *valueChecks) error {
	pricing := route.Pricing
	for _, required := range []string{
		billing.MeterInputTokens,
		billing.MeterOutputTokens,
	} {
		if len(pricing[required]) == 0 {
			return fmt.Errorf("%s is missing required pricing meter %s", owner, required)
		}
	}
	if (route.Capabilities.ImplicitPromptCaching || route.Capabilities.ExplicitPromptCaching) &&
		len(pricing[billing.MeterCachedInputTokens]) == 0 {
		return fmt.Errorf("%s is missing required pricing meter %s", owner, billing.MeterCachedInputTokens)
	}
	for meterKey, rates := range pricing {
		switch {
		case tokenPricingMeters[meterKey]:
			if !checks.tokenRates(rates) {
				return fmt.Errorf("%s has invalid token rates for %s", owner, meterKey)
			}
		case callPricingMeters[meterKey]:
			if !checks.exactRates(rates, billing.RatePerThousandCalls) {
				return fmt.Errorf("%s has invalid call rates for %s", owner, meterKey)
			}
		case meterKey == meterOpenAIChatCompletionSearchPreviewModelCalls:
			if !checks.exactRates(
				rates,
				ratePerThousandSearchContextLowCalls,
				ratePerThousandSearchContextMediumCalls,
				ratePerThousandSearchContextHighCalls,
			) {
				return fmt.Errorf("%s has invalid search-context rates for %s", owner, meterKey)
			}
		default:
			return fmt.Errorf("%s uses unsupported pricing meter %s", owner, meterKey)
		}
	}
	// Claude reports every cache write by its lifetime, and billing an unpriced write as ordinary
	// input would undercharge it. OpenAI's format reports its 12-hour writes apart from the default
	// ones, which a deployment that prices the longer lifetime prices too.
	if UsesClaudeWire(schemas.ModelProvider(providerID), modelID) {
		if len(pricing[billing.MeterCacheWriteInputTokens]) > 0 || len(pricing[billing.MeterCacheWrite12hInputTokens]) > 0 {
			return fmt.Errorf("%s uses OpenAI cache-write pricing", owner)
		}
		for _, required := range []string{
			billing.MeterCacheWrite5mInputTokens,
			billing.MeterCacheWrite1hInputTokens,
		} {
			if len(pricing[required]) == 0 {
				return fmt.Errorf("%s is missing Anthropic pricing meter %s", owner, required)
			}
		}
	} else if len(pricing[billing.MeterCacheWrite5mInputTokens]) > 0 ||
		len(pricing[billing.MeterCacheWrite1hInputTokens]) > 0 {
		return fmt.Errorf("%s uses Anthropic cache-write meters", owner)
	} else if len(pricing[billing.MeterCacheWrite12hInputTokens]) > 0 && len(pricing[billing.MeterCacheWriteInputTokens]) == 0 {
		return fmt.Errorf("%s prices 12-hour cache writes without default ones", owner)
	}
	return nil
}

func (c *valueChecks) tokenRates(rates map[string]string) bool {
	if _, ok := rates[billing.RatePerMillionTokens]; !ok {
		return false
	}
	for key, raw := range rates {
		if _, isContextRate := billing.ContextCutoff(key); key != billing.RatePerMillionTokens && !isContextRate {
			return false
		}
		if !c.rate(raw) {
			return false
		}
	}
	return true
}

func (c *valueChecks) exactRates(rates map[string]string, keys ...string) bool {
	if len(rates) != len(keys) {
		return false
	}
	for _, key := range keys {
		if !c.rate(rates[key]) {
			return false
		}
	}
	return true
}

func validateReasoningEfforts(owner string, efforts []string) error {
	previousRank := -1
	for _, effort := range efforts {
		rank := reasoningEffortIndex(effort)
		if rank < 0 {
			return fmt.Errorf("%s has unsupported reasoning effort %s", owner, effort)
		}
		if rank <= previousRank {
			return fmt.Errorf("%s reasoning efforts are not in canonical order", owner)
		}
		previousRank = rank
	}
	return nil
}

func validateModelReasoning(modelID string, model compiledModel) error {
	if err := validateReasoningEfforts("model "+modelID, model.ReasoningEfforts); err != nil {
		return err
	}
	if model.Reasoning == "unsupported" &&
		(len(model.ReasoningEfforts) > 0 || model.ReasoningMaxTokens != nil) {
		return fmt.Errorf("model %s exposes controls for unsupported reasoning", modelID)
	}
	for alias, effort := range model.ReasoningEffortAliases {
		if reasoningEffortIndex(alias) < 0 || stringIn(model.ReasoningEfforts, alias) ||
			!stringIn(model.ReasoningEfforts, effort) && (effort != "none" || model.Reasoning != "optional") {
			return fmt.Errorf("model %s has an invalid alias of the reasoning effort %s", modelID, alias)
		}
	}
	if budget := model.ReasoningMaxTokens; budget != nil &&
		(budget.Minimum < 1 || budget.Maximum < budget.Minimum || budget.Maximum >= model.MaxOutputTokens) {
		return fmt.Errorf("model %s has an invalid manual reasoning token limit", modelID)
	}
	return nil
}

func validateDeploymentReasoningInheritance(deploymentID string, model compiledModel, deployment *compiledDeployment) error {
	// A provider decides whether its deployment reasons always, never or at the request's choice,
	// but it cannot give reasoning to a model that has none.
	if model.Reasoning == "unsupported" && deployment.Reasoning != "unsupported" {
		return fmt.Errorf("deployment %s enables model-unsupported reasoning", deploymentID)
	}
	for _, route := range deployment.Routes {
		for _, effort := range route.ReasoningEfforts {
			if !stringIn(model.ReasoningEfforts, effort) {
				return fmt.Errorf("deployment %s enables a model-unsupported reasoning effort", deploymentID)
			}
		}
	}
	if deployment.ReasoningMaxTokens == nil {
		return nil
	}
	if model.ReasoningMaxTokens == nil ||
		deployment.ReasoningMaxTokens.Minimum < model.ReasoningMaxTokens.Minimum ||
		deployment.ReasoningMaxTokens.Maximum > model.ReasoningMaxTokens.Maximum {
		return fmt.Errorf("deployment %s expands the model reasoning token range", deploymentID)
	}
	return nil
}

func validateReasoningConfiguration(deploymentID, providerID, modelAuthorID string, deployment *compiledDeployment, graph compiledGraph) error {
	if deployment.Reasoning == "unsupported" {
		exposed := deployment.ReasoningMaxTokens != nil
		for _, route := range deployment.Routes {
			exposed = exposed || len(route.ReasoningEfforts) > 0
		}
		if exposed {
			return fmt.Errorf("deployment %s exposes controls for unsupported reasoning", deploymentID)
		}
	}
	if budget := deployment.ReasoningMaxTokens; budget != nil {
		if !UsesClaudeWire(schemas.ModelProvider(providerID), deployment.ModelID) || budget.Minimum < 1 || budget.Maximum < budget.Minimum || budget.Maximum >= deployment.MaxOutputTokens {
			return fmt.Errorf("deployment %s has an invalid manual reasoning token limit", deploymentID)
		}
	}
	if deployment.Upstream.ReasoningMode == "" {
		return nil
	}
	if (providerID != "openai" && providerID != "azure") || deployment.Upstream.ReasoningMode != "pro" ||
		modelAuthorID != "openai" {
		return fmt.Errorf("deployment %s has an invalid fixed reasoning mode", deploymentID)
	}
	for routeID := range deployment.Routes {
		if graph.Routes[routeID].Interface != "responses" {
			return fmt.Errorf("deployment %s fixed reasoning mode requires the Responses API", deploymentID)
		}
	}
	return nil
}

func validateQualifierAliases(
	owners map[string]string,
	kind string,
	id string,
	aliases []string,
) error {
	if len(aliases) > maxAliasesPerNode {
		return fmt.Errorf("%s %s has too many aliases", kind, id)
	}
	for _, qualifier := range append([]string{id}, aliases...) {
		if qualifier == "" || strings.ContainsAny(qualifier, "/: \t\r\n") {
			return fmt.Errorf("%s qualifier %q is not canonical", kind, qualifier)
		}
		// The model field matches qualifiers as it matches IDs.
		qualifier = normalizedID(qualifier)
		if existing := owners[qualifier]; existing != "" && existing != id {
			return fmt.Errorf(
				"%s qualifier %s is shared by %s and %s",
				kind,
				qualifier,
				existing,
				id,
			)
		}
		owners[qualifier] = id
	}
	return nil
}

func validDate(value string) bool {
	parsed, err := time.Parse(time.DateOnly, value)
	return err == nil && parsed.Format(time.DateOnly) == value
}

func hasAnyKey[A, B any](left map[string]A, right map[string]B) bool {
	for key := range left {
		if _, ok := right[key]; ok {
			return true
		}
	}
	return false
}

func sameKeys[A, B any](left map[string]A, right map[string]B) bool {
	if len(left) != len(right) {
		return false
	}
	for key := range left {
		if _, ok := right[key]; !ok {
			return false
		}
	}
	return true
}

// listsAcceptedInterfaces reports whether a route lists only interfaces that the gateway accepts
// on it, each once. A route can list fewer, so that a gateway serves an interface before catalogs
// list it.
func listsAcceptedInterfaces(listed, served []string) bool {
	for index, name := range listed {
		if !slices.Contains(served, name) || slices.Contains(listed[:index], name) {
			return false
		}
	}
	return len(listed) > 0
}
