package catalog

import (
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type policyDeploymentData struct {
	ApprovalRequired    bool               `json:"approvalRequired"`
	Capabilities        Capabilities       `json:"capabilities"`
	Companies           []string           `json:"companies"`
	ContextWindowTokens int                `json:"contextWindowTokens"`
	MaxInputTokens      int                `json:"maxInputTokens"`
	DataHandling        policyDataHandling `json:"dataHandling"`
	// InferenceDataHandling is the model call's own data handling, without the hosted tools.
	InferenceDataHandling policyDataHandling  `json:"inferenceDataHandling"`
	DocumentFormats       DocumentFormats     `json:"documentFormats"`
	Hosting               string              `json:"hosting"`
	InputLimits           InputLimits         `json:"inputLimits"`
	InputModalities       []string            `json:"inputModalities"`
	MaxOutputTokens       int                 `json:"maxOutputTokens"`
	ModelID               string              `json:"modelId"`
	OutputModalities      []string            `json:"outputModalities"`
	Pricing               Pricing             `json:"pricing"`
	PromptCacheMinimum    *int                `json:"promptCacheMinimumTokens"`
	Reasoning             string              `json:"reasoning"`
	ReasoningDefault      *string             `json:"reasoningDefault"`
	ReasoningEfforts      []string            `json:"reasoningEfforts"`
	ReasoningMaxTokens    *ReasoningMaxTokens `json:"reasoningMaxTokens"`
	RetirementDate        *string             `json:"retirementDate"`
	Sampling              Sampling            `json:"sampling"`
	Upstream              compiledUpstream    `json:"upstream"`
	WeightPrecision       string              `json:"weightPrecision"`
}

// policyDataHandling is a deployment's data handling as policies read it, with each location's
// places: the location and every place that contains it, so that a policy can name a region.
type policyDataHandling struct {
	DataHandling     `json:",inline"`
	ProcessingWithin []string `json:"processingWithin"`
	StorageWithin    []string `json:"storageWithin"`
}

// policyCredentialData is the pair's credential as policies read it: its kind and the account
// options that apply to the deployment.
type policyCredentialData struct {
	Kind           string   `json:"kind"`
	AccountOptions []string `json:"accountOptions"`
}

// policyRequestData are the facts of a request. A function finds its value when a policy asks.
type policyRequestData struct {
	Authentication string `json:"authentication"`
	BodyBytes      int    `json:"bodyBytes"`
	// ClientCountry is the client's country as the request's record names it, and ClientWithin
	// lists it with every region that covers it.
	ClientCountry       string     `json:"clientCountry"`
	ClientTools         []string   `json:"clientTools"`
	ClientWithin        []string   `json:"clientWithin"`
	EstimatedTextTokens func() int `json:"estimatedTextTokens"`
	HostedTools         []string   `json:"hostedTools"`
	Interface           string     `json:"interface"`
	KeyExchange         string     `json:"keyExchange"`
	// MaxOutputTokens is the most that the deployment writes for the request.
	MaxOutputTokens func() int `json:"maxOutputTokens"`
	MCPServers      []string   `json:"mcpServers"`
	// MCPServersWithoutApproval lists the servers that can run a call without the client's approval.
	MCPServersWithoutApproval []string `json:"mcpServersWithoutApproval"`
	MCPTools                  []string `json:"mcpTools"`
	// Model lists the terms that the request's model field names.
	Model []string `json:"model"`
	// Params lists what the request sets beside its prompt.
	Params []string `json:"params"`
	// ReasoningEffort is how much the model reasons for the request on the deployment.
	ReasoningEffort func() string `json:"reasoningEffort"`
	// Store reports whether the request asks its provider to keep its content: store,
	// conversation or a container.
	Store bool `json:"store"`
	// StoredInput reports whether the model reads input that the provider holds and the gateway
	// never sees: previous_response_id, conversation, a file search's vector stores, or a
	// container's files and skills.
	StoredInput    bool        `json:"storedInput"`
	SystemMessages func() bool `json:"systemMessages"`
	Transport      string      `json:"transport"`
}

// resolvedPolicyValues are the facts that policies read about one candidate. Most expressions of a
// request take what an earlier candidate gave for the same records, so each value is made when an
// expression first reads it.
type resolvedPolicyValues struct {
	context policy.Context
	// state is the catalog state that the facts come from.
	state *snapshot
	// candidate is the deployment and the credential that the facts are of, or nil for the facts of a
	// model alone.
	candidate *ResolvedRequest
	nodes     map[string]policyNode
	fields    map[string]cachedPolicyValue
	blends    map[policy.BlendedPrice]cachedPolicyValue
}

type cachedPolicyValue struct {
	value policy.Value
	ok    bool
}

type policyNode struct {
	id     string
	fields any
}

// policyNames returns the names that policies give the records of the catalog.
func (s *snapshot) policyNames() *policy.Names {
	if s == nil || s.index == nil {
		return nil
	}
	return s.index.policyNames
}

// policyContext returns the context in which a request evaluates the facts of these records.
func (s *snapshot) policyContext(now time.Time, budget *policy.CELBudget, records policy.Records) policy.Context {
	context := policy.Context{Time: now, Budget: budget, Names: s.policyNames(), Records: records}
	if s != nil && s.policyResults != nil {
		context.Results = s.policyResults()
	}
	return context
}

// path returns the records that the deployment lies under through its route.
func (d *Deployment) path() policy.Path {
	path := policy.Path{Selection: policy.Selection{
		policy.AuthorKind: d.AuthorID, policy.ProviderKind: d.providerID(), policy.RouteKind: d.RouteID,
		policy.ModelKind: d.ModelID, policy.DeploymentKind: d.ID,
	}}
	if d.snapshot != nil {
		path.Groups = d.snapshot.graph.Models[d.ModelID].GroupIDs
	}
	return path
}

// providerID returns the ID of the provider of the deployment's route.
func (d *Deployment) providerID() string {
	if d.snapshot == nil {
		return ""
	}
	return d.snapshot.graph.Routes[d.RouteID].ProviderID
}

// validatePolicyVocabulary rejects a value of a changed node that policies read but cannot name,
// because a policy that compares a field with a value outside its vocabulary fails at save. A
// deployment's values differ by route. Requests set the request fields.
func validatePolicyVocabulary(state *snapshot, changed compiledGraph, checks *valueChecks) error {
	paths := make(map[string][]string)
	for _, path := range policy.VocabularyPaths() {
		root, _, _ := strings.Cut(path, ".")
		paths[root] = append(paths[root], path)
	}
	if err := validateNodeVocabulary("author", changed.Authors, paths["author"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("model", changed.Models, paths["model"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("provider", changed.Providers, paths["provider"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("route", changed.Routes, paths["route"], checks); err != nil {
		return err
	}
	for _, deploymentID := range slices.Sorted(maps.Keys(changed.Deployments)) {
		for _, routeID := range sortedRouteIDs(changed.Deployments[deploymentID]) {
			deployment, _ := state.deploymentFromCompiledAt(deploymentID, state.graph.Routes[routeID], time.Time{})
			values := newResolvedPolicyValues(&ResolvedRequest{Deployment: deployment}, "")
			if err := validateVocabulary("deployment "+deploymentID+" route "+routeID, values, paths["deployment"], checks); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNodeVocabulary[T any](root string, nodes map[string]T, paths []string, checks *valueChecks) error {
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		values := &resolvedPolicyValues{nodes: map[string]policyNode{root: {id: id, fields: nodes[id]}}}
		if err := validateVocabulary(root+" "+id, values, paths, checks); err != nil {
			return err
		}
	}
	return nil
}

func validateVocabulary(owner string, values *resolvedPolicyValues, paths []string, checks *valueChecks) error {
	for _, path := range paths {
		value, ok := values.resolveField(path)
		if !ok {
			continue
		}
		items := value.Strings
		if value.Type == "string" {
			items = []string{value.String}
		}
		if item, invalid := checks.field(path, items); invalid {
			return fmt.Errorf("%s has %s %q outside the policy vocabulary", owner, path, item)
		}
	}
	return nil
}

// newResolvedPolicyValues returns the facts of a candidate. credential stands for the facts of its
// credential (candidateFacts.key).
func newResolvedPolicyValues(candidate *ResolvedRequest, credential string) *resolvedPolicyValues {
	deployment := &candidate.Deployment
	if use := candidate.contentUse().key(); use != "" {
		credential += "\x00" + use
	}
	records := policy.Records{Path: deployment.path(), Account: credential}
	return &resolvedPolicyValues{context: deployment.snapshot.policyContext(candidate.policyTime, candidate.policyBudget, records), state: deployment.snapshot, candidate: candidate}
}

// readNode returns the value that expressions read fields from by this name. The facts of a model
// alone hold only the model and its author.
func (v *resolvedPolicyValues) readNode(name string) (policyNode, bool) {
	graph, records := &v.state.graph, &v.context.Records.Selection
	modelID, routeID := records[policy.ModelKind], records[policy.RouteKind]
	switch name {
	case "author":
		id := graph.Models[modelID].AuthorID
		return policyNode{id: id, fields: graph.Authors[id]}, true
	case "model":
		return policyNode{id: modelID, fields: graph.Models[modelID]}, true
	}
	if v.candidate == nil {
		return policyNode{}, false
	}
	switch name {
	case "deployment":
		return policyNode{id: records[policy.DeploymentKind], fields: v.candidate.policyDeploymentData()}, true
	case "route":
		return policyNode{id: routeID, fields: graph.Routes[routeID]}, true
	case "provider":
		id := graph.Routes[routeID].ProviderID
		return policyNode{id: id, fields: graph.Providers[id]}, true
	case "credential":
		return policyNode{fields: policyCredentialData{Kind: v.candidate.credentialKind, AccountOptions: append([]string{}, v.candidate.accountOptions...)}}, true
	}
	return policyNode{fields: v.candidate.policyRequestData()}, true
}

// policyDeploymentData is the candidate's deployment as policies read it.
func (r *ResolvedRequest) policyDeploymentData() policyDeploymentData {
	deployment, graph := &r.Deployment, &r.Deployment.snapshot.graph
	compiled := graph.Deployments[deployment.ID]
	// The record of the route that the candidate serves holds its limits and sampling.
	served := compiled.Routes[deployment.RouteID]
	// A hosted tool that the request lets the model call can send its content further, so the
	// policy reads the deployment's data handling joined with the tools', and the model call's own
	// beside it, which lets a policy accept a tool by name.
	dataHandling, inference := r.EffectiveDataHandling(), r.InferenceDataHandling()
	return policyDeploymentData{
		Capabilities:        deployment.Capabilities,
		ContextWindowTokens: deployment.ContextWindowTokens,
		MaxInputTokens:      deployment.MaxInputTokens,
		DataHandling: policyDataHandling{
			DataHandling:     dataHandling,
			ProcessingWithin: deployment.Locations.Containing(dataHandling.ProcessingLocation),
			StorageWithin:    deployment.Locations.Containing(dataHandling.StorageLocation),
		},
		InferenceDataHandling: policyDataHandling{
			DataHandling:     inference,
			ProcessingWithin: deployment.Locations.Containing(inference.ProcessingLocation),
			StorageWithin:    deployment.Locations.Containing(inference.StorageLocation),
		},
		DocumentFormats:    served.DocumentFormats,
		Hosting:            deployment.Hosting,
		InputLimits:        served.InputLimits,
		InputModalities:    deployment.InputModalities,
		MaxOutputTokens:    deployment.MaxOutputTokens,
		ModelID:            deployment.ModelID,
		OutputModalities:   deployment.OutputModalities,
		Pricing:            deployment.Pricing,
		PromptCacheMinimum: compiled.PromptCacheMinimumTokens,
		Reasoning:          deployment.Reasoning,
		ReasoningDefault:   compiled.ReasoningDefault,
		ReasoningEfforts:   deployment.ReasoningEfforts,
		ReasoningMaxTokens: deployment.ReasoningMaxTokens,
		RetirementDate:     compiled.RetirementDate,
		Upstream:           compiled.Upstream,
		Companies:          receivingCompanies(graph.Providers[graph.Routes[deployment.RouteID].ProviderID].CompanyID, deployment.Hosting, dataHandling.SharedWith),
		ApprovalRequired:   len(deployment.RequiredAccountOptions) > 0,
		Sampling:           served.Sampling,
		WeightPrecision:    deployment.WeightPrecision,
	}
}

// receivingCompanies lists each company that receives a request once: the provider's, the
// hosting, and each one that the request is shared with, which a hosted tool can add to.
func receivingCompanies(provider, hosting string, sharedWith []string) []string {
	companies := []string{provider}
	for _, company := range append([]string{hosting}, sharedWith...) {
		if !slices.Contains(companies, company) {
			companies = append(companies, company)
		}
	}
	return companies
}

// policyRequestData is the request as policies read it. A candidate without a request, as when
// the catalog checks its values, reads no request facts.
func (r *ResolvedRequest) policyRequestData() policyRequestData {
	hostedTools := make([]string, len(r.tools.enabled))
	for i, tool := range r.tools.enabled {
		hostedTools[i] = string(tool)
	}
	data := policyRequestData{
		BodyBytes: r.policyBodyBytes, HostedTools: hostedTools, Interface: r.Interface(),
		Model: r.policyModel, Store: r.keeps(), StoredInput: r.providerState.Reads != "",
	}
	if facts := r.policyFacts; facts != nil {
		data.ClientTools, data.MCPServers, data.MCPTools, data.SystemMessages = facts.clientTools, facts.mcpServers, facts.mcpTools, facts.systemMessages
		data.MCPServersWithoutApproval, data.EstimatedTextTokens = facts.mcpUnattended, facts.estimatedTextTokens
	}
	if r.params != nil {
		data.Params = r.params.names
		data.MaxOutputTokens, data.ReasoningEffort = r.maxOutputTokens, r.reasoningLevel
	}
	if arrival := r.policyArrival; arrival != nil {
		data.ClientCountry, data.ClientWithin = arrival.Client.RecordedCountry(), arrival.Client.Within()
		data.Transport, data.KeyExchange, data.Authentication = arrival.Transport, arrival.KeyExchange, arrival.Authentication
	}
	return data
}

func (v *resolvedPolicyValues) PolicyContext() *policy.Context { return &v.context }

// admits reports whether the deployment lists of a configuration leave the candidate's deployment.
func (v *resolvedPolicyValues) admits(config *policy.Config) bool {
	return config == nil || config.Routing.Admits(v.context.Names, &v.context.Records.Path)
}

// listsOrigin locates the first of a configuration's deployment lists that leaves the candidate's
// deployment out.
func (v *resolvedPolicyValues) listsOrigin(config *policy.Config) *policy.Origin {
	if origin, ok := config.NodesOrigin(v.context.Names, &v.context.Records.Path); ok {
		return &origin
	}
	return nil
}

// node returns the value that expressions read fields from by this name, which it reads once.
func (v *resolvedPolicyValues) node(name string) (policyNode, bool) {
	node, held := v.nodes[name]
	if held || v.state == nil {
		return node, held
	}
	node, held = v.readNode(name)
	if held {
		if v.nodes == nil {
			v.nodes = make(map[string]policyNode)
		}
		v.nodes[name] = node
	}
	return node, held
}

func (v *resolvedPolicyValues) PolicyValue(path string) (policy.Value, bool) {
	if v == nil {
		return policy.Value{}, false
	}
	if cached, exists := v.fields[path]; exists {
		return cached.value, cached.ok
	}
	value, ok := v.resolveField(path)
	if v.fields == nil {
		v.fields = make(map[string]cachedPolicyValue)
	}
	v.fields[path] = cachedPolicyValue{value, ok}
	return value, ok
}

// A candidate view belongs to one routing pass and is immutable. Cache missing
// values too; repeated predicates and sorting must not reparse catalog prices.
func (v *resolvedPolicyValues) PolicyBlendedPrice(blend policy.BlendedPrice) (policy.Value, bool) {
	if cached, exists := v.blends[blend]; exists {
		return cached.value, cached.ok
	}
	value, ok := blend.Value(v)
	if v.blends == nil {
		v.blends = make(map[policy.BlendedPrice]cachedPolicyValue)
	}
	v.blends[blend] = cachedPolicyValue{value, ok}
	return value, ok
}

func (v *resolvedPolicyValues) PolicyTokenPrice(meter string, promptTokens int64) (policy.Value, bool) {
	if v.candidate == nil {
		return policy.Value{}, false
	}
	rates := v.candidate.Deployment.Pricing[meter]
	return policy.DecimalValue(rates[billing.TokenRateKey(rates, int(promptTokens))])
}

func (v *resolvedPolicyValues) resolveField(path string) (policy.Value, bool) {
	fieldType, ok := policy.FieldType(path)
	if v == nil || !ok {
		return policy.Value{}, false
	}
	root, rest, _ := strings.Cut(path, ".")
	node, ok := v.node(root)
	if !ok {
		return policy.Value{}, false
	}
	if rest == "id" {
		return policy.Value{Type: fieldType, String: node.id}, true
	}
	current := reflect.ValueOf(node.fields)
	for name := range strings.SplitSeq(rest, ".") {
		if current, ok = policyChild(current, name); !ok {
			return policy.Value{}, false
		}
	}
	return typedPolicyValue(current, fieldType, path)
}

func policyChild(value reflect.Value, name string) (reflect.Value, bool) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return reflect.Value{}, false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return reflect.Value{}, false
	}
	switch value.Kind() {
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return reflect.Value{}, false
		}
		child := value.MapIndex(reflect.ValueOf(name))
		return child, child.IsValid()
	case reflect.Struct:
		if index, ok := policyFields(value.Type())[name]; ok {
			return value.FieldByIndex(index), true
		}
	}
	return reflect.Value{}, false
}

var policyFieldIndexes sync.Map // reflect.Type -> immutable map of JSON names to field index paths

// policyFields indexes the fields of a struct type by JSON name, so policies parse each type's
// tags once rather than on every read. The fields of an inline struct read as the struct's own.
func policyFields(shape reflect.Type) map[string][]int {
	if fields, ok := policyFieldIndexes.Load(shape); ok {
		return fields.(map[string][]int)
	}
	fields := make(map[string][]int, shape.NumField())
	for index := range shape.NumField() {
		field := shape.Field(index)
		if field.PkgPath != "" {
			continue
		}
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if field.Anonymous && options == "inline" {
			for inner, path := range policyFields(field.Type) {
				fields[inner] = append([]int{index}, path...)
			}
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = []int{index}
	}
	stored, _ := policyFieldIndexes.LoadOrStore(shape, fields)
	return stored.(map[string][]int)
}

func typedPolicyValue(value reflect.Value, fieldType string, path string) (policy.Value, bool) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer || value.Kind() == reflect.Func) {
		if value.IsNil() {
			return policy.Value{}, false
		}
		// A function field computes its value when a policy reads it.
		if value.Kind() == reflect.Func {
			value = value.Call(nil)[0]
			continue
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return policy.Value{}, false
	}
	switch fieldType {
	case "boolean":
		if value.Kind() != reflect.Bool {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Boolean: value.Bool()}, true
	case "decimal":
		if value.Kind() != reflect.String {
			return policy.Value{}, false
		}
		return policy.DecimalValue(value.String())
	case "integer":
		var integer *big.Int
		switch value.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			integer = big.NewInt(value.Int())
		case reflect.String:
			var valid bool
			integer, valid = new(big.Int).SetString(value.String(), 10)
			if !valid {
				return policy.Value{}, false
			}
		default:
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Integer: integer}, true
	case "string":
		if value.Kind() != reflect.String || value.String() == "" {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, String: value.String()}, true
	case "string_list":
		if value.Kind() != reflect.Slice || value.IsNil() {
			return policy.Value{}, false
		}
		stringsValue, ok := value.Interface().([]string)
		if !ok {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Strings: stringsValue}, true
	default:
		return policy.Value{}, false
	}
}
