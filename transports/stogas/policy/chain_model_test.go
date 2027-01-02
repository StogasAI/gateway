package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
)

// The model below restates how the policies of a chain combine, from their JSON alone. For one
// request it decides which rules and limits count, and which settings of the default rules others
// replace. What is left is a chain of plain requirements, so a chain must give the request what
// that plain chain gives every request. Orderings follow scope, so the model states them itself.

// modelPolicy is one policy of a chain.
type modelPolicy struct {
	scope Scope
	id    string
	// own holds the policy's own settings by path, and rules and limits what its names hold.
	own    map[string]any
	rules  map[string]modelRule
	limits map[string]modelLimit
}

type modelTargets struct{ include, exclude []string }

type modelRule struct {
	mode, when string
	modelTargets
	settings map[string]any
}

type modelLimit struct {
	when string
	modelTargets
}

// modelRequest is what the conditions read.
type modelRequest struct{ chat, stored, openai bool }

func (r modelRequest) values() ruleValues {
	text := func(first bool, yes, no string) Value {
		if first {
			return Value{Type: "string", String: yes}
		}
		return Value{Type: "string", String: no}
	}
	return ruleValues{"request.interface": text(r.chat, "chat_completions", "responses"), "request.storedInput": {Type: "boolean", Boolean: r.stored},
		"request.store": {Type: "boolean", Boolean: r.stored && r.openai}, "provider.id": text(r.openai, "openai", "azure")}
}

var modelRequests = func() []modelRequest {
	var requests []modelRequest
	for bits := range 8 {
		requests = append(requests, modelRequest{bits&1 != 0, bits&2 != 0, bits&4 != 0})
	}
	return requests
}()

// modelConditions are the conditions of rules and limits, with what each reads and matches.
var modelConditions = map[string]struct {
	candidate bool
	matches   func(modelRequest) bool
}{
	"":                    {false, func(modelRequest) bool { return true }},
	"request.storedInput": {false, func(r modelRequest) bool { return r.stored }},
	// A deployment that keeps nothing reads what a request stores as false.
	"request.store": {true, func(r modelRequest) bool { return r.stored && r.openai }},
	"request.interface == 'chat_completions'":                                         {false, func(r modelRequest) bool { return r.chat }},
	"provider.id == 'openai'":                                                         {true, func(r modelRequest) bool { return r.openai }},
	"provider.id != 'openai' && request.interface != 'chat_completions'":              {true, func(r modelRequest) bool { return !r.openai && !r.chat }},
	"provider.id == 'openai' || request.interface == 'chat_completions'":              {true, func(r modelRequest) bool { return r.openai || r.chat }},
	"request.storedInput && !(request.interface in ['chat_completions', 'messages'])": {false, func(r modelRequest) bool { return r.stored && !r.chat }},
}

// modelSection is the setting that a path belongs to: each setting of these sections combines on its own,
// the two sides of a list together, and every other section as one.
func modelSection(path string) string {
	parts := strings.Split(path, ".")
	if slices.Contains([]string{"access", "input", "output", "timeouts", "routing", "textExtraction"}, parts[0]) {
		return strings.Join(parts[:2], ".")
	}
	return parts[0]
}

// nested puts each value at its path.
func nested(settings map[string]any) map[string]any {
	document := map[string]any{}
	for path, value := range settings {
		at, keys := document, strings.Split(path, ".")
		for _, key := range keys[:len(keys)-1] {
			next, _ := at[key].(map[string]any)
			if next == nil {
				next = map[string]any{}
				at[key] = next
			}
			at = next
		}
		at[keys[len(keys)-1]] = value
	}
	return document
}

func (t modelTargets) write(document map[string]any) {
	if t.include != nil {
		document["include"] = t.include
	}
	if t.exclude != nil {
		document["exclude"] = t.exclude
	}
}

// document is the policy as an owner writes it. The organization lets requests set everything.
func (p modelPolicy) document() map[string]any {
	document := nested(p.own)
	if p.scope == OrganizationScope {
		document["delegation"] = map[string]any{"requests": true}
	}
	rules := map[string]any{}
	for name, rule := range p.rules {
		body := nested(rule.settings)
		if rule.mode != "" {
			body["mode"] = rule.mode
		}
		if rule.when != "" {
			body["when"] = rule.when
		}
		rule.write(body)
		rules[name] = body
	}
	if len(rules) > 0 {
		document["rules"] = rules
	}
	limits := map[string]any{}
	for name, limit := range p.limits {
		body := map[string]any{"requests": 10}
		if limit.when != "" {
			body["when"] = limit.when
		}
		limit.write(body)
		limits[name] = body
	}
	if len(limits) > 0 {
		document["limits"] = limits
	}
	return document
}

// skips reports whether a chain skips what the policy at position gives these targets.
func (t modelTargets) skips(chain []modelPolicy, position int) bool {
	below := map[string]bool{}
	kind := "key:service"
	for _, entry := range chain {
		if entry.scope == MemberScope {
			kind = "key:member"
		}
	}
	for _, entry := range chain[position+1:] {
		switch entry.scope {
		case FolderScope, RoleScope, MemberScope, KeyScope:
			below[string(entry.scope)+":"+entry.id] = true
			if entry.scope == MemberScope || entry.scope == KeyScope {
				below[kind] = true
			}
		}
	}
	names := func(list []string) bool {
		return slices.ContainsFunc(list, func(name string) bool { return below[name] })
	}
	return names(t.exclude) || t.include != nil && len(below) > 0 && !names(t.include)
}

// modelPart is a group of settings that applies to a request.
type modelPart struct {
	policy    int
	rule      string
	preferred bool
	settings  map[string]any
}

// modelResult is what a chain gives a request.
type modelResult struct {
	parts    []modelPart
	replaced []replacedSetting
	limits   []LimitMatch
	// sorts lists the criteria of the orderings by their expressions.
	sorts                   []string
	affinity, fallbackOrder string
	// pairs are what the policies say about the metadata, by key.
	pairs   map[string]modelPair
	reports []string
}

// modelPair is the value of a key of the metadata, the policy that decides it and, for a default, its rule.
type modelPair struct {
	value, rule string
	policy      int
}

func modelOutcome(chain []modelPolicy, request modelRequest) modelResult {
	var result modelResult
	matches := func(when string) bool { return modelConditions[when].matches(request) }
	for index, policy := range chain {
		result.parts = append(result.parts, modelPart{index, "", false, policy.own})
	}
	for index, policy := range chain {
		for _, name := range slices.Sorted(maps.Keys(policy.rules)) {
			rule := policy.rules[name]
			if rule.skips(chain, index) {
				continue
			}
			if rule.mode == "report_only" {
				result.reports = append(result.reports, policy.id+" "+name)
			} else if matches(rule.when) {
				result.parts = append(result.parts, modelPart{index, name, rule.mode == "default", rule.settings})
			}
		}
		for _, name := range slices.Sorted(maps.Keys(policy.limits)) {
			limit := policy.limits[name]
			conditional := limit.when != "" || limit.include != nil || limit.exclude != nil
			if conditional && matches(limit.when) && !limit.skips(chain, index) {
				result.limits = append(result.limits, LimitMatch{Source: index, Name: name})
			}
		}
	}

	// A default yields each setting that a requirement sets, or a default of a nearer policy.
	sets := func(part modelPart, section string) bool {
		for path := range part.settings {
			if modelSection(path) == section {
				return true
			}
		}
		return false
	}
	kept := slices.Clone(result.parts)
	for index, part := range result.parts {
		if !part.preferred {
			continue
		}
		settings := maps.Clone(part.settings)
		sections := map[string]bool{}
		for path := range settings {
			if !slices.Contains(placedPaths, path) {
				sections[modelSection(path)] = true
			}
		}
		for _, section := range slices.Sorted(maps.Keys(sections)) {
			var by []modelPart
			nearest := part.policy
			for _, other := range result.parts {
				if !other.preferred && sets(other, section) {
					by = append(by, other)
				}
			}
			if len(by) == 0 {
				for _, other := range result.parts {
					if other.preferred && other.policy > part.policy && sets(other, section) {
						nearest = max(nearest, other.policy)
					}
				}
				for _, other := range result.parts {
					if nearest > part.policy && other.preferred && other.policy == nearest && sets(other, section) {
						by = append(by, other)
					}
				}
			}
			if len(by) == 0 {
				continue
			}
			// The first policy of the chain is named, and its own settings before its rules.
			first := slices.MinFunc(by, func(a, b modelPart) int {
				return cmp.Or(cmp.Compare(a.policy, b.policy), cmp.Compare(a.rule, b.rule))
			})
			result.replaced = append(result.replaced, replacedSetting{Setting: section, Default: Origin{Source: part.policy, Rule: part.rule},
				By: Origin{Source: first.policy, Rule: first.rule}, Others: len(by) - 1})
			maps.DeleteFunc(settings, func(path string, _ any) bool { return modelSection(path) == section })
		}
		kept[index].settings = settings
	}
	result.parts = kept

	// Every ordering applies: requirements from the organization inward, then defaults from the
	// request outward. A criterion that repeats cannot break the ties it left.
	add := func(part modelPart) {
		criteria, _ := part.settings["routing.sort"].([]any)
		for _, criterion := range criteria {
			if by := criterion.(map[string]any)["by"].(string); !slices.Contains(result.sorts, by) {
				result.sorts = append(result.sorts, by)
			}
		}
	}
	for _, part := range result.parts {
		if !part.preferred {
			add(part)
		}
	}
	for _, part := range slices.Backward(result.parts) {
		if part.preferred {
			add(part)
		}
	}
	// The broadest requirement gives the affinity, or else the nearest default.
	for _, part := range slices.Backward(result.parts) {
		if value, ok := part.settings["routing.affinity"].(string); ok && !part.preferred {
			result.affinity = value
		}
	}
	for _, part := range result.parts {
		if value, ok := part.settings["routing.affinity"].(string); ok && part.preferred && !slices.ContainsFunc(result.parts, func(other modelPart) bool {
			return !other.preferred && other.settings["routing.affinity"] != nil
		}) {
			result.affinity = value
		}
	}
	// Every pair applies, and of one key the broadest requirement, or else the nearest default.
	result.pairs = map[string]modelPair{}
	for _, part := range result.parts {
		pairs, _ := part.settings["metadata"].(map[string]any)
		for key, value := range pairs {
			if found, set := result.pairs[key]; part.preferred && (!set || found.rule != "") || !part.preferred && !set {
				result.pairs[key] = modelPair{value.(string), part.rule, part.policy}
			}
		}
	}
	// The broadest requirement gives the fallback order, and a policy's rule before its own setting.
	// Without one, only the nearest default is left.
	for policy := range chain {
		for _, part := range result.parts {
			if value, ok := part.settings["routing.fallbackOrder"].(string); ok && part.policy == policy {
				result.fallbackOrder = value
			}
		}
		if result.fallbackOrder != "" {
			break
		}
	}
	return result
}

// orderingPaths follow scope, so the plain chain leaves them out. placedPaths are those of them that a rule
// sets only as a default for every request.
var (
	orderingPaths = []string{"routing.sort", "routing.affinity", "metadata", "routing.fallbackOrder"}
	placedPaths   = orderingPaths[:3]
)

// compileModel compiles a document as a gateway does, with encrypted sections left closed.
func compileModel(t testing.TB, document map[string]any) *Source {
	t.Helper()
	parsed, err := ParseSourceDocument([]byte(encode(document)))
	if err != nil {
		t.Fatalf("%s: %v", encode(document), err)
	}
	source, err := parsed.RoutingSource()
	if err != nil {
		t.Fatalf("%s: %v", encode(document), err)
	}
	return source
}

// composeModel composes a chain, the request's own policy last.
func composeModel(t testing.TB, chain []modelPolicy) *Config {
	t.Helper()
	var sources []ScopedSource
	var request *Request
	for _, policy := range chain {
		if policy.scope != RequestScope {
			sources = append(sources, ScopedSource{Scope: policy.scope, ID: policy.id, Value: compileModel(t, policy.document())})
			continue
		}
		raw := []byte(encode(policy.document()))
		var err error
		if request, err = CompileRequest(raw, "org", nil); err != nil {
			t.Fatalf("request policy %s: %v", raw, err)
		}
	}
	config, err := ComposeSources(sources)
	if err != nil {
		t.Fatalf("%s: %v", describeChain(chain), err)
	}
	if config, err = ApplyRequest(config, request); err != nil {
		t.Fatalf("%s: %v", describeChain(chain), err)
	}
	return config
}

func describeChain(chain []modelPolicy) string {
	lines := make([]string, len(chain))
	for index, policy := range chain {
		lines[index] = fmt.Sprintf("%d %s %s %s", index, policy.scope, policy.id, encode(policy.document()))
	}
	return strings.Join(lines, "\n")
}

// settingsOf is every setting that a request gets, apart from the orderings.
func settingsOf(t testing.TB, config *Config) string {
	t.Helper()
	routing := config.Routing
	routing.Query, routing.Affinity, routing.FallbackOrder = nil, "", ""
	settings := map[string]any{"access": config.Access, "input": config.Input, "output": config.Output, "timeouts": config.Timeouts, "routing": routing}
	if err := inspectProcessing(config.ProcessingSources, settings); err != nil {
		t.Fatal(err)
	}
	// The plain chain holds the parts of the rules after every policy, so checkChain compares the order.
	if instructions, ok := settings["instructions"].(*Instructions); ok {
		texts := strings.Split(instructions.Text, "\n\n")
		slices.Sort(texts)
		settings["instructions"] = strings.Join(texts, "\n\n")
	}
	if classification, ok := settings["classification"].([]Classifier); ok {
		settings["classification"] = slices.SortedFunc(slices.Values(classification), func(a, b Classifier) int { return cmp.Compare(encode(a), encode(b)) })
	}
	var opaque []string
	for _, entry := range config.ActiveEncryptedSections {
		opaque = append(opaque, fmt.Sprint(entry.Units.sectionNames(), entry.EncryptionKeyIDs()))
	}
	var filters []string
	if query := config.Routing.Query; query != nil {
		for _, filter := range query.Filters {
			filters = append(filters, filter.Source)
		}
	}
	settings["filters"], settings["opaque"] = filters, opaque
	return encode(settings)
}

// checkChain compares what a chain gives a request with the model.
func checkChain(t testing.TB, chain []modelPolicy, config *Config, request modelRequest, plain func([]ScopedSource) *Config) {
	t.Helper()
	want := modelOutcome(chain, request)
	active, err := config.Activate(request.values())
	if err != nil {
		t.Fatalf("%+v: %v\n%s", request, err, describeChain(chain))
	}
	var sources []ScopedSource
	for _, part := range want.parts {
		settings := maps.Clone(part.settings)
		for _, path := range orderingPaths {
			delete(settings, path)
		}
		if part.rule != "" && len(settings) == 0 {
			continue
		}
		sources = append(sources, ScopedSource{Scope: chain[part.policy].scope, Value: compileModel(t, nested(settings))})
	}
	if got, want := settingsOf(t, active), settingsOf(t, plain(sources)); got != want {
		t.Fatalf("%+v: the settings differ\n got %s\nwant %s\n%s", request, got, want, describeChain(chain))
	}
	var texts []string
	for _, part := range slices.SortedStableFunc(slices.Values(want.parts), func(a, b modelPart) int {
		return cmp.Or(cmp.Compare(a.policy, b.policy), cmp.Compare(a.rule, b.rule))
	}) {
		instructions, _ := part.settings["instructions"].(map[string]any)
		if text, _ := instructions["text"].(string); text != "" && !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	if got, want := active.Instructions(), strings.Join(texts, "\n\n"); got != want {
		t.Fatalf("%+v: instructions %q, want %q\n%s", request, got, want, describeChain(chain))
	}
	var models, asked []string
	for _, part := range slices.SortedStableFunc(slices.Values(want.parts), func(a, b modelPart) int {
		return cmp.Or(cmp.Compare(a.policy, b.policy), cmp.Compare(a.rule, b.rule))
	}) {
		entries, _ := part.settings["classification"].([]any)
		for _, entry := range entries {
			model, _ := entry.(map[string]any)
			required := !slices.ContainsFunc(slices.Collect(maps.Keys(anyMap(model["metadata"]))), func(key string) bool {
				pair, set := want.pairs[key]
				return !set || pair.rule != ""
			})
			if text := encode(model); model != nil && !required && !slices.Contains(models, text) {
				models = append(models, text)
			}
		}
	}
	for _, model := range active.ModelClassifiers() {
		asked = append(asked, encode(map[string]any{"model": model.Model, "metadata": model.Metadata}))
	}
	if !slices.Equal(asked, models) {
		t.Fatalf("%+v: models %q, want %q\n%s", request, asked, models, describeChain(chain))
	}
	if !slices.Equal(active.ActiveLimits, want.limits) {
		t.Fatalf("%+v: limits %v, want %v\n%s", request, active.ActiveLimits, want.limits, describeChain(chain))
	}
	if got := replacedSettings(active); !slices.Equal(got, want.replaced) {
		t.Fatalf("%+v: replaced %+v, want %+v\n%s", request, got, want.replaced, describeChain(chain))
	}
	var sorts, reports []string
	if active.Routing.Query != nil {
		for _, criterion := range active.Routing.Query.OrderBy {
			sorts = append(sorts, criterion.By)
		}
	}
	for _, report := range active.ReportOnlyRules {
		reports = append(reports, chain[report.Origin.Source].id+" "+report.Origin.Rule)
	}
	if !slices.Equal(sorts, want.sorts) || active.Routing.Affinity != want.affinity || active.Routing.FallbackOrder != want.fallbackOrder || !slices.Equal(reports, want.reports) {
		t.Fatalf("%+v: sort %q affinity %q order %q reports %q, want %+v\n%s", request, sorts, active.Routing.Affinity, active.Routing.FallbackOrder, reports, want, describeChain(chain))
	}
	// What a request sends replaces a default and never a requirement.
	sent := map[string]string{"team": "sent", "own": "sent"}
	recorded := maps.Clone(sent)
	for key, pair := range want.pairs {
		if _, own := sent[key]; !own || pair.rule == "" {
			recorded[key] = pair.value
		}
	}
	if got := active.PolicyMetadata().Record(maps.Clone(sent)); !maps.Equal(got, recorded) {
		t.Fatalf("%+v: recorded %v, want %v\n%s", request, got, recorded, describeChain(chain))
	}
}

func anyMap(value any) map[string]any {
	object, _ := value.(map[string]any)
	return object
}

// checkOrigins compares the policy or the rule that each refusal names with the model: the first of
// the chain whose settings refuse alone, where a policy's own settings stand before its rules. It
// returns how many refusals it compared.
func checkOrigins(t testing.TB, rng *rand.Rand, chain []modelPolicy, active *Config, parts []modelPart, plain func([]ScopedSource) *Config) int {
	t.Helper()
	at := func(part modelPart) Origin { return Origin{Source: part.policy, Rule: part.rule} }
	alone := make(map[Origin]*Config, len(parts))
	var filters []Origin
	for _, part := range parts {
		// A policy cannot require a key that its models set, as a default rule's metadata can.
		settings := maps.Clone(part.settings)
		delete(settings, "metadata")
		alone[at(part)] = plain([]ScopedSource{{Scope: OrganizationScope, Value: compileModel(t, nested(settings))}})
		if part.settings["routing.filter"] != nil {
			filters = append(filters, at(part))
		}
	}
	parts = slices.Clone(parts)
	slices.SortFunc(parts, func(a, b modelPart) int { return cmp.Or(cmp.Compare(a.policy, b.policy), cmp.Compare(a.rule, b.rule)) })
	refusals := 0
	check := func(name string, refuses func(*Config) bool, origin func() (Origin, bool)) {
		t.Helper()
		got, found := origin()
		first := slices.IndexFunc(parts, func(part modelPart) bool { return refuses(alone[at(part)]) })
		if found != refuses(active) || found != (first >= 0) || found && got != at(parts[first]) {
			t.Fatalf("%s: refused %t by %+v (%t), want the part at %d of %+v\n%s", name, refuses(active), got, found, first, parts, describeChain(chain))
		}
		if found {
			refusals++
		}
	}
	pick := func(values ...string) string { return values[rng.IntN(len(values))] }
	now := time.Date(2026, 1, 1+rng.IntN(7), rng.IntN(24), rng.IntN(60), 0, 0, time.UTC)
	class, kind, _ := strings.Cut(pick("/", "image/", "image/png", "image/gif", "application/pdf", "text/plain"), "/")
	if kind != "" {
		kind = class + "/" + kind
	}
	candidate := testPath(pick("openai", "anthropic", "xai"), pick("openai", "azure", "aws"), pick("openai-chat-completions", "openai-responses", "other"),
		pick("gpt-5.5", "gpt-5.6-sol", "gpt-6-luna"), pick("openai-gpt-5.5", "azure-gpt-5.6-sol", "other"),
		[][]string{nil, {"gpt"}, {"gpt", "gpt-5"}, {"claude"}, {"claude", "claude-opus"}}[rng.IntN(5)]...)
	arrival := Arrival{Client: Client{Address: netip.MustParseAddr(pick("10.1.2.3", "10.1.9.1", "10.9.0.1", "192.168.1.1", "172.16.0.1")), Country: pick("US", "DE", "FR", "JP", "")},
		Transport: pick(transports...), KeyExchange: pick(keyExchanges...), Authentication: pick(AuthenticationSecret, AuthenticationWorkload, AuthenticationDashboard),
		WorkloadIssuer: pick("https://a.example", "https://b.example", "https://c.example")}
	list, _ := active.Refuses(arrival)
	setting := active.InputCheck()
	check("access at "+fmt.Sprintf("%+v", arrival), func(c *Config) bool { refusing, _ := c.Access.refuses(arrival, list); return refusing != 0 },
		func() (Origin, bool) { return active.AccessOrigin(arrival, list) })
	check("schedule at "+now.String(), func(c *Config) bool { return c.DeniedAt(now) }, func() (Origin, bool) { return active.DenyOrigin(now) })
	check("ASCII", func(c *Config) bool { return c.Input != nil && c.Input.ASCIIOnly }, active.ASCIIOrigin)
	check("input check", func(c *Config) bool { return setting != "" && c.InputCheck() == setting }, active.InputCheckOrigin)
	check("media type "+class+" "+kind, func(c *Config) bool { return c.MediaTypes().Refuses(class, kind) }, func() (Origin, bool) { return active.MediaTypesOrigin(class, kind) })
	check("missing keys", func(c *Config) bool { return c.Routing.BlocksMissingKeys() }, active.MissingEncryptionKeysOrigin)
	check("nodes", func(c *Config) bool { return !c.Routing.Admits(anyNames, &candidate) }, func() (Origin, bool) { return active.NodesOrigin(anyNames, &candidate) })
	dropped := [][]string{nil, {"seed"}, {"top_k"}, {"temperature", "unknown_fields"}, {"seed", "top_k"}, {"unknown_fields"}}[rng.IntN(6)]
	check("dropped parameters "+strings.Join(dropped, " "), func(c *Config) bool { return len(c.DropParameters().Refuses(dropped)) > 0 },
		func() (Origin, bool) { return active.DropParametersOrigin(dropped) })
	for index, want := range filters {
		if got, found := active.FilterOrigin(index); !found || got != want {
			t.Fatalf("filter %d of %+v, want %+v\n%s", index, got, want, describeChain(chain))
		}
	}
	var processing []RefusingSetting
	for _, part := range parts {
		for _, section := range alone[at(part)].RefusingSettings() {
			processing = append(processing, RefusingSetting{section.Settings, at(part)})
		}
	}
	if got := active.RefusingSettings(); !slices.Equal(got, processing) {
		t.Fatalf("refusing settings %+v, want %+v\n%s", got, processing, describeChain(chain))
	}
	return refusals + len(filters) + len(processing)
}

func plainChain(t testing.TB) func([]ScopedSource) *Config {
	return func(sources []ScopedSource) *Config {
		t.Helper()
		config, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		// Encrypted sections wait for a request.
		if config, err = config.Activate(ruleValues{}); err != nil {
			t.Fatal(err)
		}
		return config
	}
}

// requestWidePaths apply to a whole request, so a rule whose condition reads the candidate and a
// credential's policy leave them out.
var requestWidePaths = []string{"routing.fallbacks", "routing.fallbackOrder", "timeouts.totalSeconds", "padding", "pacing"}

// refusalPaths are what a report-only rule can hold.
func refusalPath(path string) bool {
	return strings.HasPrefix(path, "access.") || strings.HasPrefix(path, "routing.nodes.") || path == "routing.filter" || path == "routing.dropParameters"
}

// The random chains below cover every setting, so a new one fails here until it has values.
func TestTheChainModelCoversEverySetting(t *testing.T) {
	var covered Permission
	for _, choice := range requirementChoices {
		covered |= sectionPermission(modelSection(choice.path))
	}
	if want := requestPermissions &^ (permissionSort | permissionAffinity | permissionFallbackOrder | permissionMetadata | permissionEncrypted); covered != want {
		t.Fatalf("settings without values: %q", (want &^ covered).sectionNames())
	}
}

// Every kind of chain that a key, a folder, a role, a member or a request can have, with random
// settings, rules and limits of every kind at each policy that can hold them, combines as the
// model says for every request.
func TestEveryChainCombinesAsTheModelSays(t *testing.T) {
	const groups, chains = 8, 100
	envelope := encryptedValue(t)
	counts := make([]map[string]int, groups)
	t.Run("chains", func(t *testing.T) {
		for group := range groups {
			t.Run(fmt.Sprint(group), func(t *testing.T) {
				t.Parallel()
				rng := rand.New(rand.NewPCG(21, uint64(group)))
				counts[group] = map[string]int{}
				for range chains {
					chain := randomChain(rng, envelope, counts[group])
					config := composeModel(t, chain)
					for _, request := range modelRequests {
						checkChain(t, chain, config, request, plainChain(t))
						active, err := config.Activate(request.values())
						if err != nil {
							t.Fatal(err)
						}
						counts[group]["named refusal"] += checkOrigins(t, rng, chain, active, modelOutcome(chain, request).parts, plainChain(t))
					}
					checkInspection(t, chain)
				}
			})
		}
	})
	seen := map[string]int{}
	for _, count := range counts {
		for place, times := range count {
			seen[place] += times
		}
	}
	// Each kind of place occurred often enough to say something.
	for _, place := range []string{"named refusal", "required", "default", "report_only", "include", "exclude", "limit", "conditional limit", "service key", "member key", "request", "credential", "four folders", "three roles", "encrypted", "every key of a kind", "model of a classification"} {
		if seen[place] < 20 {
			t.Errorf("only %d chains with %s", seen[place], place)
		}
	}
}

func encryptedValue(t testing.TB) map[string]any {
	t.Helper()
	envelope := customerkey.Envelope{Version: 1, KeyID: strings.Repeat("a", 128), Salt: strings.Repeat("A", 43), Nonce: strings.Repeat("A", 16), Blob: strings.Repeat("A", 64)}
	if err := envelope.Validate(MaxSourceBytes); err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(encode(map[string]any{"encrypted": envelope})), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func modelID(number int) string { return fmt.Sprintf("018f6f3d-0000-7000-8000-%012x", number) }

func randomChain(rng *rand.Rand, envelope map[string]any, seen map[string]int) []modelPolicy {
	scopes := []Scope{OrganizationScope}
	folders := rng.IntN(5)
	scopes = append(scopes, slices.Repeat([]Scope{FolderScope}, folders)...)
	if folders == 4 {
		seen["four folders"]++
	}
	member, key := rng.IntN(2) == 0, rng.IntN(8) != 0
	if member {
		roles := rng.IntN(4)
		scopes = append(append(scopes, slices.Repeat([]Scope{RoleScope}, roles)...), MemberScope)
		if roles == 3 {
			seen["three roles"]++
		}
	}
	if key && rng.IntN(3) == 0 {
		scopes = append(scopes, CredentialScope)
		seen["credential"]++
	}
	if key {
		scopes = append(scopes, KeyScope)
		seen[map[bool]string{true: "member key", false: "service key"}[member]]++
		if rng.IntN(3) == 0 {
			scopes = append(scopes, RequestScope)
			seen["request"]++
		}
	}
	// The IDs of the chain by the kind that lists name, and one that is not in the chain.
	ids := map[Scope][]string{FolderScope: {modelID(100)}, RoleScope: {modelID(100)}, MemberScope: {modelID(100)}, KeyScope: {modelID(100), "service", "member"}}
	chain := make([]modelPolicy, len(scopes))
	for index, scope := range scopes {
		chain[index] = modelPolicy{scope: scope, id: modelID(index)}
		if scope == RequestScope {
			chain[index].id = ""
		}
		if ids[scope] != nil {
			ids[scope] = append(ids[scope], modelID(index))
		}
	}
	for index := range chain {
		randomPolicy(rng, &chain[index], ids, envelope, seen)
	}
	return chain
}

func randomPolicy(rng *rand.Rand, policy *modelPolicy, ids map[Scope][]string, envelope map[string]any, seen map[string]int) {
	scope := policy.scope
	line := scope == OrganizationScope || scope == FolderScope || scope == KeyScope || scope == RequestScope
	above := scope == OrganizationScope || scope == FolderScope
	settings := func(odds int, allowed func(string) bool) map[string]any {
		out := map[string]any{}
		for _, choice := range requirementChoices {
			if rng.IntN(odds) == 0 && allowed(choice.path) && !(scope == CredentialScope && slices.Contains(requestWidePaths, choice.path)) {
				out[choice.path] = choice.values[rng.IntN(len(choice.values))]
			}
		}
		// A policy cannot deny everything that it allows.
		for path := range out {
			list, side := strings.CutSuffix(path, ".allow")
			allow, _ := out[path].([]string)
			deny, _ := out[list+".deny"].([]string)
			if side && !slices.ContainsFunc(allow, func(id string) bool { return !slices.Contains(deny, id) }) && len(allow) > 0 {
				delete(out, list+".deny")
			}
		}
		// A request opens its encrypted settings with a key that it sends.
		if scope != RequestScope && rng.IntN(odds) == 0 && allowed("redaction") {
			out["redaction"] = envelope
			seen["encrypted"]++
		}
		return out
	}
	sort := func() []any {
		criteria := []any{map[string]any{"by": []string{"provider.id", "model.id", "route.id", "deployment.id"}[rng.IntN(4)]}}
		if rng.IntN(2) == 0 {
			criteria = append(criteria, map[string]any{"by": "random()"})
		}
		return criteria
	}
	affinity := func() string { return []string{AffinityConversation, AffinityNone}[rng.IntN(2)] }
	order := func() string {
		return []string{FallbackOrderFailure, FallbackOrderCredentials, FallbackOrderDeployments}[rng.IntN(3)]
	}
	pairs := func() map[string]any {
		own := string(policy.scope) + policy.id
		out := map[string]any{[]string{"team", "env"}[rng.IntN(2)]: own}
		if rng.IntN(2) == 0 {
			out["cost center"] = own
		}
		return out
	}
	// asks adds a model to the classification of settings. It sets a key that the policy itself does not require.
	asks := func(settings map[string]any) {
		keys := slices.DeleteFunc([]string{"team", "env", "intent"}, func(key string) bool { return anyMap(policy.own["metadata"])[key] != nil })
		entries := []any{map[string]any{"model": []string{"gpt-6-luna", "claude-haiku-5-5"}[rng.IntN(2)], "metadata": map[string]any{keys[rng.IntN(len(keys))]: []string{"a", "b"}}}}
		if settings["classification"] != nil {
			entries = append(entries, "language")
		}
		settings["classification"] = entries
		seen["model of a classification"]++
	}
	targets := func() modelTargets {
		var out modelTargets
		if !above {
			return out
		}
		listed := map[string]bool{}
		list := func(kinds ...Scope) (names []string) {
			for _, kind := range kinds {
				for _, id := range ids[kind] {
					if name := string(kind) + ":" + id; rng.IntN(4) == 0 && !listed[name] {
						listed[name], names = true, append(names, name)
						if len(id) < 10 {
							seen["every key of a kind"]++
						}
					}
				}
			}
			return names
		}
		if rng.IntN(3) == 0 {
			if out.include = list(FolderScope, RoleScope, MemberScope, KeyScope); out.include != nil {
				seen["include"]++
			}
		}
		if rng.IntN(3) == 0 {
			if out.exclude = list(FolderScope, MemberScope, KeyScope); out.exclude != nil {
				seen["exclude"]++
			}
		}
		return out
	}
	conditions := slices.Sorted(maps.Keys(modelConditions))
	policy.own = settings(14, func(string) bool { return true })
	if line && rng.IntN(4) == 0 {
		policy.own["routing.sort"] = sort()
	}
	if line && rng.IntN(4) == 0 {
		policy.own["routing.affinity"] = affinity()
	}
	if line && rng.IntN(3) == 0 {
		policy.own["metadata"] = pairs()
		seen["metadata"]++
	}
	if line && rng.IntN(4) == 0 {
		asks(policy.own)
	}
	if line && rng.IntN(6) == 0 {
		policy.own["routing.fallbackOrder"] = order()
	}
	policy.rules, policy.limits = map[string]modelRule{}, map[string]modelLimit{}
	ordered, labeled := false, false
	for index := range rng.IntN(4) {
		rule := modelRule{mode: []string{"", "required", "default", "default", "report_only"}[rng.IntN(5)]}
		if rng.IntN(2) == 0 {
			rule.when = conditions[rng.IntN(len(conditions))]
		}
		rule.modelTargets = targets()
		if rule.mode == "default" && !line {
			rule.mode = ""
		}
		candidate := modelConditions[rule.when].candidate
		rule.settings = settings(10, func(path string) bool {
			return !(candidate && slices.Contains(requestWidePaths, path)) && (rule.mode != "report_only" || refusalPath(path))
		})
		plain := rule.when == "" && rule.include == nil && rule.exclude == nil
		if rule.mode == "default" && plain && !ordered && rng.IntN(3) == 0 {
			rule.settings["routing.sort"], ordered = sort(), true
			if rng.IntN(2) == 0 {
				rule.settings["routing.affinity"] = affinity()
			}
		}
		if rule.mode == "default" && plain && !labeled && rng.IntN(2) == 0 {
			rule.settings["metadata"], labeled = pairs(), true
			seen["default metadata"]++
		}
		if line && !candidate && rule.mode != "report_only" && rng.IntN(3) == 0 &&
			!slices.ContainsFunc(slices.Collect(maps.Values(policy.rules)), func(other modelRule) bool { return other.settings["routing.fallbackOrder"] != nil }) {
			rule.settings["routing.fallbackOrder"] = order()
		}
		if line && rule.mode != "report_only" && rng.IntN(4) == 0 {
			asks(rule.settings)
		}
		if len(rule.settings) == 0 {
			rule.settings["routing.filter"] = "provider.id != 'x'"
		}
		policy.rules[fmt.Sprintf("r%d", index)] = rule
		seen[cmp.Or(rule.mode, "required")]++
	}
	if scope == RequestScope {
		return
	}
	for index := range rng.IntN(3) {
		limit := modelLimit{modelTargets: targets()}
		if rng.IntN(2) == 0 {
			limit.when = conditions[rng.IntN(len(conditions))]
		}
		policy.limits[fmt.Sprintf("l%d", index)] = limit
		seen["limit"]++
		if limit.when != "" || limit.include != nil || limit.exclude != nil {
			seen["conditional limit"]++
		}
	}
}

// checkInspection compares the combined view of a chain with the model: the rules and limits that it
// lists, which of them the chain skips, and which settings of the defaults it marks as replaced.
func checkInspection(t testing.TB, chain []modelPolicy) {
	t.Helper()
	saved := slices.DeleteFunc(slices.Clone(chain), func(policy modelPolicy) bool { return policy.scope == RequestScope })
	entries := make([]InspectionSource, len(saved))
	for index, policy := range saved {
		entries[index] = InspectionSource{Scope: policy.scope, ID: policy.id, Config: json.RawMessage(encode(policy.document()))}
	}
	inspection, err := inspectSources(entries, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, describeChain(saved))
	}
	outcomes := map[modelRequest]modelResult{}
	for _, request := range modelRequests {
		outcomes[request] = modelOutcome(saved, request)
	}
	excluded := func(targets modelTargets, position int) bool {
		return targets.exclude != nil && modelTargets{exclude: targets.exclude}.skips(saved, position)
	}
	var shown, want []string
	for _, kind := range []string{"rules", "limits"} {
		items, _ := inspection.Effective[kind].([]map[string]any)
		for _, item := range items {
			position := slices.IndexFunc(saved, func(policy modelPolicy) bool {
				return policy.id == item["policy"].(map[string]any)["id"]
			})
			shown = append(shown, fmt.Sprint(kind, position, item["name"], item["skipped"] != nil))
			if fields, _ := item["config"].(map[string]json.RawMessage); fields["include"] != nil || fields["exclude"] != nil {
				t.Fatalf("%v names other resources\n%s", item, describeChain(saved))
			}
			if kind == "limits" {
				continue
			}
			rule := saved[position].rules[item["name"].(string)]
			replaced, _ := item["replaced"].([]map[string]any)
			for path := range rule.settings {
				section := modelSection(path)
				if slices.Contains(placedPaths, path) || rule.mode != "default" || item["skipped"] != nil {
					continue
				}
				mark := slices.IndexFunc(replaced, func(entry map[string]any) bool { return entry["setting"] == section })
				for _, request := range modelRequests {
					if !modelConditions[rule.when].matches(request) {
						continue
					}
					found := slices.ContainsFunc(outcomes[request].replaced, func(entry replacedSetting) bool {
						return entry.Setting == section && entry.Default == Origin{Source: position, Rule: item["name"].(string)}
					})
					// An unmarked setting is never replaced, and one marked without a condition always is.
					if found && mark < 0 || !found && mark >= 0 && replaced[mark]["conditional"] == nil {
						t.Fatalf("%+v: %v marks %s wrongly: replaced %v\n%s", request, item, section, found, describeChain(saved))
					}
				}
			}
		}
	}
	for position, policy := range saved {
		for name, rule := range policy.rules {
			unplaced := maps.Clone(rule.settings)
			for _, path := range placedPaths {
				delete(unplaced, path)
			}
			skipped := excluded(rule.modelTargets, position)
			if (skipped || !rule.skips(saved, position)) && len(unplaced) > 0 {
				want = append(want, fmt.Sprint("rules", position, name, skipped))
			}
		}
		for name, limit := range policy.limits {
			skipped := excluded(limit.modelTargets, position)
			if skipped || !limit.skips(saved, position) {
				want = append(want, fmt.Sprint("limits", position, name, skipped))
			}
		}
	}
	slices.Sort(shown)
	slices.Sort(want)
	if !slices.Equal(shown, want) {
		t.Fatalf("the combined view lists %q, want %q\n%s", shown, want, describeChain(saved))
	}
	pairs, values := map[string]modelPair{}, Metadata{}
	from, _ := inspection.Effective["metadataFrom"].(map[string]any)
	effective, _ := inspection.Effective["metadata"].(Metadata)
	for key, value := range from {
		entry := value.(map[string]any)
		rule, _ := entry["rule"].(string)
		position := slices.IndexFunc(saved, func(policy modelPolicy) bool { return policy.id == entry["policy"].(map[string]any)["id"] })
		pairs[key], values[key] = modelPair{effective[key], rule, position}, effective[key]
	}
	if want := outcomes[modelRequests[0]].pairs; !maps.Equal(pairs, want) || !maps.Equal(values, effective) {
		t.Fatalf("the combined view shows the metadata %v of %v, want %v\n%s", effective, from, want, describeChain(saved))
	}
}

// Each setting alone, over every chain of the organization, two folders, a key and a request, in
// which each policy leaves the setting out, requires it, prefers it, requires or prefers it only for
// some requests, or requires one value and prefers another.
func TestEachSettingFollowsRequirementsThenTheNearestDefault(t *testing.T) {
	const when = "request.storedInput"
	scopes := []Scope{OrganizationScope, FolderScope, FolderScope, KeyScope}
	choices := map[string][]any{
		"routing.affinity":      {AffinityNone, AffinityConversation},
		"routing.fallbackOrder": {FallbackOrderCredentials, FallbackOrderDeployments, FallbackOrderFailure},
		"metadata":              {map[string]any{"team": "a"}, map[string]any{"team": "b", "env": "b"}, map[string]any{"env": "c"}},
	}
	for _, choice := range requirementChoices {
		choices[choice.path] = choice.values
	}
	ask := func(key string) any {
		return map[string]any{"model": "gpt-6-luna", "metadata": map[string]any{key: []string{"a", "b"}}}
	}
	choices["classification"] = []any{[]any{"language"}, []any{ask("intent")}, []any{}, []any{ask("tone"), "hidden_characters"}}
	for path, values := range choices {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			value := func(index int) map[string]any {
				return map[string]any{path: values[index%len(values)]}
			}
			states := make([][]modelPolicy, len(scopes))
			sources := make([][]*Source, len(scopes))
			for position, scope := range scopes {
				here, other := value(position), value(position+1)
				for _, policy := range []modelPolicy{
					{},
					{own: here},
					{rules: map[string]modelRule{"r": {settings: here, when: when}}},
					{rules: map[string]modelRule{"r": {mode: "default", settings: here}}},
					{rules: map[string]modelRule{"r": {mode: "default", settings: here, when: when}}},
					{own: here, rules: map[string]modelRule{"r": {mode: "default", settings: other}}},
				} {
					// One rule at most sets the affinity or metadata, and only as a default for every request.
					if rule := policy.rules["r"]; slices.Contains(placedPaths, path) && rule.settings != nil && (rule.mode != "default" || rule.when != "") {
						continue
					}
					policy.scope, policy.id = scope, modelID(position)
					states[position] = append(states[position], policy)
					sources[position] = append(sources[position], compileModel(t, policy.document()))
				}
			}
			// The plain chains repeat, so each combines once.
			plain := map[string]*Config{}
			compose := func(chain []ScopedSource) *Config {
				key := ""
				for _, source := range chain {
					key += string(source.Scope) + source.Value.Digest
				}
				if plain[key] == nil {
					plain[key] = plainChain(t)(chain)
				}
				return plain[key]
			}
			count := len(states[0])
			for number := range count * count * count * count {
				chain, composed := make([]modelPolicy, len(scopes)), make([]ScopedSource, len(scopes))
				for position, rest := 0, number; position < len(scopes); position, rest = position+1, rest/count {
					chain[position] = states[position][rest%count]
					composed[position] = ScopedSource{Scope: scopes[position], ID: chain[position].id, Value: sources[position][rest%count]}
				}
				config, err := ComposeSources(composed)
				if err != nil {
					t.Fatal(err)
				}
				for _, request := range []modelRequest{{}, {stored: true}} {
					checkChain(t, chain, config, request, compose)
				}
			}
		})
	}
}

// Every setting at every place of every policy: the compiler takes exactly what the table of
// rules below allows. The editor's schema and Control's checks are tested against the compiler
// (Control's own tests), so this is the one statement of what a policy may say.
func TestEverySettingAtEveryPlaceOfEveryPolicy(t *testing.T) {
	other := modelID(7)
	values := map[string]any{"routing.sort": []any{map[string]any{"by": "provider.id"}}, "routing.affinity": "none", "routing.fallbackOrder": "credentials", "metadata": map[string]any{"team": "support"}}
	for _, choice := range requirementChoices {
		values[choice.path] = choice.values[0]
	}
	places := map[string]modelRule{
		"required":                 {},
		"required by name":         {mode: "required"},
		"required for requests":    {when: "request.storedInput"},
		"required for candidates":  {when: "provider.id == 'openai'"},
		"required for some":        {modelTargets: modelTargets{include: []string{"key:" + other}}},
		"required except for some": {modelTargets: modelTargets{exclude: []string{"key:" + other}}},
		"default":                  {mode: "default"},
		"default for requests":     {mode: "default", when: "request.storedInput"},
		"default for candidates":   {mode: "default", when: "provider.id == 'openai'"},
		"default for some":         {mode: "default", modelTargets: modelTargets{include: []string{"folder:" + other}}},
		"default except for some":  {mode: "default", modelTargets: modelTargets{exclude: []string{"key:service"}}},
		"report only":              {mode: "report_only"},
		"report only for requests": {mode: "report_only", when: "request.storedInput"},
		"report only for some":     {mode: "report_only", modelTargets: modelTargets{include: []string{"role:" + other}}},
	}
	accepted := func(scope Scope, document map[string]any) error {
		raw := []byte(encode(document))
		if scope == RequestScope {
			request, err := CompileRequest(raw, "org", nil)
			if err != nil {
				return err
			}
			parent, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: compileModel(t, map[string]any{"delegation": map[string]any{"requests": true}})}})
			if err != nil {
				return err
			}
			_, err = ApplyRequest(parent, request)
			return err
		}
		source, err := CompileSource(raw)
		if err != nil {
			return err
		}
		sources := []ScopedSource{{Scope: OrganizationScope, Value: compileModel(t, map[string]any{})}, {Scope: scope, Value: source}}
		if scope == OrganizationScope {
			sources = []ScopedSource{{Scope: scope, Value: source}}
		}
		_, err = ComposeSources(sources)
		return err
	}
	for _, scope := range []Scope{OrganizationScope, FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope, RequestScope} {
		line := scope == OrganizationScope || scope == FolderScope || scope == KeyScope || scope == RequestScope
		above := scope == OrganizationScope || scope == FolderScope
		for path, value := range values {
			ordering := slices.Contains(orderingPaths, path)
			wide := slices.Contains(requestWidePaths, path) || ordering
			allowed := !(ordering && !line) && !(wide && scope == CredentialScope)
			check := func(place string, want bool, document map[string]any) {
				if err := accepted(scope, document); (err == nil) != want || err != nil && !errors.Is(err, ErrInvalidConfig) {
					t.Errorf("%s policy, %s %s: %v, want accepted %v", scope, path, place, err, want)
				}
			}
			check("itself", allowed, nested(map[string]any{path: value}))
			for place, rule := range places {
				rule.settings = map[string]any{path: value}
				listed := rule.include != nil || rule.exclude != nil
				want := allowed && (!listed || above)
				if slices.Contains(placedPaths, path) {
					want = want && rule.mode == "default" && rule.when == "" && !listed
				}
				want = want && !(modelConditions[rule.when].candidate && wide) && !(rule.mode == "default" && !line) &&
					!(rule.mode == "report_only" && !refusalPath(path))
				check(place, want, modelPolicy{scope: FolderScope, rules: map[string]modelRule{"r": rule}}.document())
			}
		}
		// Limits stand only in a saved policy's own limits, with the same conditions and lists as a rule.
		for _, limit := range []modelLimit{{}, {when: "request.storedInput"}, {when: "provider.id == 'openai'"},
			{include: []string{"key:member"}}, {exclude: []string{"member:" + other}}} {
			want := scope != RequestScope && (above || limit.include == nil && limit.exclude == nil)
			document := modelPolicy{scope: FolderScope, limits: map[string]modelLimit{"l": limit}}.document()
			if err := accepted(scope, document); (err == nil) != want {
				t.Errorf("%s policy, limit %+v: %v, want accepted %v", scope, limit, err, want)
			}
		}
	}
}
