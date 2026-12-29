package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// HostedTool is a tool that the provider, or a service that it calls, runs only when a request
// lists it.
type HostedTool string

const (
	HostedToolWebSearch       HostedTool = "web_search"
	HostedToolWebFetch        HostedTool = "web_fetch"
	HostedToolMCP             HostedTool = "mcp"
	HostedToolFileSearch      HostedTool = "file_search"
	HostedToolCodeInterpreter HostedTool = "code_interpreter"
	HostedToolShell           HostedTool = "shell"
	HostedToolImageGeneration HostedTool = "image_generation"
	// HostedToolAdvisor lets Claude ask another Claude model for advice while it writes. That model
	// reads the whole conversation on a deployment of its own (Deployment.Advisor), at whose prices
	// its tokens bill.
	HostedToolAdvisor HostedTool = "advisor"
	// Grounding with Google Maps, which only Gemini runs, and Web Grounding for Enterprise and
	// grounding with a data store of Agent Search, which it runs only on Google Cloud. OpenAI's
	// formats have no type for them, so a request names each by its ID, which is the name of
	// Google's field.
	HostedToolEnterpriseWebSearch HostedTool = "enterprise_web_search"
	HostedToolGoogleMaps          HostedTool = "google_maps"
	HostedToolVertexAISearch      HostedTool = "vertex_ai_search"
	// HostedToolToolSearch searches the request's own tools for those that it defers, and
	// HostedToolPrograms runs programs that the model writes to call them, without a network or a
	// container. Both read nothing else, send nothing to anyone and cost only their tokens. So the
	// catalog offers them as capabilities (Deployment.searchesTools and
	// Capabilities.ProgrammaticToolCalling), and neither policies nor data handling count them as
	// hosted tools.
	HostedToolToolSearch HostedTool = "tool_search"
	HostedToolPrograms   HostedTool = "programmatic_tool_calling"
)

// The tool types of a Responses request that name Google's own tools.
const (
	ResponsesToolTypeEnterpriseWebSearch = schemas.ResponsesToolType(HostedToolEnterpriseWebSearch)
	ResponsesToolTypeGoogleMaps          = schemas.ResponsesToolType(HostedToolGoogleMaps)
	ResponsesToolTypeVertexAISearch      = schemas.ResponsesToolType(HostedToolVertexAISearch)
)

// HostedTools lists every hosted tool in canonical order.
var HostedTools = []HostedTool{
	HostedToolWebSearch, HostedToolWebFetch, HostedToolMCP, HostedToolFileSearch, HostedToolCodeInterpreter, HostedToolShell,
	HostedToolImageGeneration, HostedToolAdvisor, HostedToolEnterpriseWebSearch, HostedToolGoogleMaps, HostedToolVertexAISearch,
}

func hostedToolRank(tool HostedTool) int { return slices.Index(HostedTools, tool) }

// HostedToolOffer is a hosted tool that a deployment's route runs for it, with the call meters
// that the tool bills.
type HostedToolOffer struct {
	// Versions lists the versions of Claude's web search, web fetch or code execution that the route
	// runs for the deployment, oldest first, from the basic version that an unversioned name gets,
	// and the versions of Claude's MCP connector (ClaudeMCPConnectorVersions). Every other tool lists
	// none, because a request does not name its version.
	Versions     []string               `json:"versions,omitzero"`
	DataHandling HostedToolDataHandling `json:"dataHandling"`
	Pricing      Pricing                `json:"pricing"`
}

// HostedToolDataHandling is where a tool's own processing sends request content and what it
// keeps. Each set field can only make the deployment's value worse.
type HostedToolDataHandling struct {
	ProcessingLocation string       `json:"processingLocation,omitzero"`
	StorageLocation    string       `json:"storageLocation,omitzero"`
	RetentionDays      Stated[int]  `json:"retentionDays,omitzero"`
	TrainingUse        Stated[bool] `json:"trainingUse,omitzero"`
	ZeroDataRetention  *bool        `json:"zeroDataRetention,omitzero"`
	EndToEndEncrypted  *bool        `json:"endToEndEncrypted,omitzero"`
	TEE                *bool        `json:"tee,omitzero"`
	TEEVerified        *bool        `json:"teeVerified,omitzero"`
	// SharedWith lists the companies that the tool sends request content to.
	SharedWith []string `json:"sharedWith,omitzero"`
	// Certifications lists the deployment's certifications that cover the tool, empty when none
	// does. Nil keeps them all.
	Certifications []string `json:"certifications,omitzero"`
}

// Stated is a tool's retention or training use, which the catalog can state as unknown. Unset
// leaves the deployment's value; a nil Value is unknown.
type Stated[T any] struct {
	Set   bool
	Value *T
}

// MarshalJSON writes a set fact as the catalog states it: its value, or null when unknown.
func (s Stated[T]) MarshalJSON() ([]byte, error) { return jsonv2.Marshal(s.Value) }

func (s *Stated[T]) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	var value *T
	if err := jsonv2.UnmarshalDecode(decoder, &value); err != nil {
		return err
	}
	s.Set, s.Value = true, value
	return nil
}

// EffectiveDataHandling gives the facts of one request: the deployment's data handling, with the
// facts that each account option of its credential sets, joined with that of each hosted tool that
// the request lets the model call, so a fact holds for everything the request can cause. Options
// come first and tools join after, so an option cannot hide what a tool does. Inference itself
// stays where the deployment's own facts say. A name never makes a tool hosted: only a tool's type
// and a shell's environment do (HostedToolOf), so a client's function named web_search changes
// nothing.
//
// A request that stores (ResolvedRequest.keeps) asks the provider to keep its content, which it
// then keeps for as long as it decides, OpenAI for at least 30 days and a conversation until
// someone deletes it, where the deployment keeps what it stores. No option's retention covers that
// content: OpenAI keeps it under Modified Abuse Monitoring. Zero Data Retention makes OpenAI ignore
// store, but no option states such a rule, so a request that stores reads as stored on every
// account. A container keeps the files that its tool mounts and its code writes until it expires,
// which each use postpones, and Zero Data Retention changes none of that. An agreement still
// covers stored content: a business associate agreement covers what the service keeps as well as
// what it processes, so its grant stays wherever the deployment and the tools are still eligible.
//
// A container that can reach the network (ProviderState.Network) can send content to the domains
// that it allows, third parties that the request or the container names, so the request reads as
// sending content where no fact holds, as a remote MCP tool does. So does one of Claude's tools at a
// version that this build does not know, which no offer describes. unknown says that the request
// reaches such a network or version.
func (d Deployment) EffectiveDataHandling(options []string, tools []HostedTool, stores, unknown bool) DataHandling {
	handling := d.DataHandling
	var applied []AccountOption
	for _, option := range d.AccountOptions {
		if slices.Contains(options, option.ID) {
			option.set(&handling, d.Hosting)
			applied = append(applied, option)
		}
	}
	if stores {
		handling.RetentionDays = nil
		if handling.StorageLocation = d.DataHandling.StorageLocation; handling.StorageLocation == "none" {
			handling.StorageLocation = "unknown"
		}
	}
	// The repairs run before the tools join as well as after: what the options leave unknown, such
	// as how long a provider keeps the content that it trains on, must stay unknown when a tool
	// states a value of its own.
	d.repair(&handling)
	for _, tool := range tools {
		if offer, ok := d.HostedTools[tool]; ok {
			d.join(&handling, offer.DataHandling)
		}
		if tool == HostedToolAdvisor && d.Advisor != nil {
			d.join(&handling, d.Advisor.EffectiveDataHandling(options, nil, false, false).asEffect())
		}
	}
	if unknown {
		d.join(&handling, unknownDestination)
	}
	d.repair(&handling)
	grant(&handling, applied)
	return handling
}

// repair makes the facts keep what a deployment's own must (validateDeploymentDataHandling). A
// provider keeps the content that it trains on, and keeps it somewhere: training use ends a
// retention of no days that another option set, and a retention ends a storage of none, for the
// deployment's own place or an unknown one. A tool that keeps or trains on content ends zero data
// retention whether or not its record says so, and one that leaves the TEE ends what rests on it.
func (d Deployment) repair(handling *DataHandling) {
	if isTrue(handling.TrainingUse) && handling.RetentionDays != nil && *handling.RetentionDays == 0 {
		handling.RetentionDays = nil
	}
	if handling.StorageLocation == "none" && (handling.RetentionDays == nil || *handling.RetentionDays != 0) {
		if handling.StorageLocation = d.DataHandling.StorageLocation; handling.StorageLocation == "none" {
			handling.StorageLocation = "unknown"
		}
	}
	handling.ZeroDataRetention = handling.ZeroDataRetention && handling.StorageLocation == "none" &&
		handling.RetentionDays != nil && *handling.RetentionDays == 0 && isFalse(handling.TrainingUse)
	handling.TEEVerified = handling.TEEVerified && handling.TEE
	handling.EndToEndEncrypted = handling.EndToEndEncrypted && handling.TEE
}

// asEffect states the facts as those of a tool, for the deployment of an advisor, which reads what the
// request's own does.
func (h DataHandling) asEffect() HostedToolDataHandling {
	return HostedToolDataHandling{
		ProcessingLocation: h.ProcessingLocation, StorageLocation: h.StorageLocation,
		RetentionDays: Stated[int]{true, h.RetentionDays}, TrainingUse: Stated[bool]{true, h.TrainingUse},
		ZeroDataRetention: &h.ZeroDataRetention, EndToEndEncrypted: &h.EndToEndEncrypted, TEE: &h.TEE, TEEVerified: &h.TEEVerified,
		SharedWith: h.SharedWith, Certifications: append([]string{}, h.Certifications...),
	}
}

// advisor returns the deployment that runs the model that a request's advisor names: the model's Standard
// deployment on the same route, in the same place, because Anthropic runs the advisor where it runs the
// request. Without one nothing states what the advice costs or where it goes.
func (d Deployment) advisor(model string) *Deployment {
	state := d.snapshot
	if state == nil || model == "" {
		return nil
	}
	for _, id := range state.index.deployments[state.index.ids["model"][normalizedID(model)]][d.RouteID] {
		upstream := state.graph.Deployments[id].Upstream
		// A model before Anthropic had regions states none and runs like a global one.
		if upstream.ServiceTier != TierStandard || upstream.ReasoningMode != "" || cmp.Or(upstream.InferenceGeo, "global") != cmp.Or(d.Upstream.InferenceGeo, "global") {
			continue
		}
		if advisor, serves := state.deploymentFromCompiledAt(id, state.graph.Routes[d.RouteID], d.startedAt); serves {
			return &advisor
		}
	}
	return nil
}

// join makes handling hold for what a tool's processing does too.
func (d Deployment) join(handling *DataHandling, effect HostedToolDataHandling) {
	if effect.ProcessingLocation != "" {
		handling.ProcessingLocation = d.Locations.Join(handling.ProcessingLocation, effect.ProcessingLocation)
	}
	if effect.StorageLocation != "" {
		handling.StorageLocation = d.Locations.Join(handling.StorageLocation, effect.StorageLocation)
	}
	if effect.RetentionDays.Set {
		switch {
		case handling.RetentionDays == nil:
		case effect.RetentionDays.Value == nil:
			handling.RetentionDays = nil
		case *effect.RetentionDays.Value > *handling.RetentionDays:
			days := *effect.RetentionDays.Value
			handling.RetentionDays = &days
		}
	}
	// Training use only worsens: false, then unknown, then true. A tool that states false changes
	// nothing, so an unknown that an earlier tool or the deployment left stays unknown.
	if effect.TrainingUse.Set && !isTrue(handling.TrainingUse) && !isFalse(effect.TrainingUse.Value) {
		handling.TrainingUse = effect.TrainingUse.Value
	}
	handling.ZeroDataRetention = handling.ZeroDataRetention && !isFalse(effect.ZeroDataRetention)
	handling.EndToEndEncrypted = handling.EndToEndEncrypted && !isFalse(effect.EndToEndEncrypted)
	handling.TEE = handling.TEE && !isFalse(effect.TEE)
	handling.TEEVerified = handling.TEEVerified && !isFalse(effect.TEEVerified)
	if len(effect.SharedWith) > 0 {
		handling.SharedWith = slices.Compact(slices.Sorted(slices.Values(slices.Concat(handling.SharedWith, effect.SharedWith))))
	}
	if effect.Certifications != nil {
		handling.Certifications = slices.DeleteFunc(slices.Clone(handling.Certifications), func(id string) bool {
			return !slices.Contains(effect.Certifications, id)
		})
	}
}

// unknownDestination is what sending content to a third party that the request names does, as the
// catalog states it for a remote MCP server: nothing is known of it, and no certification covers it.
var unknownDestination = HostedToolDataHandling{
	ProcessingLocation: "unknown", StorageLocation: "unknown",
	RetentionDays: Stated[int]{Set: true}, TrainingUse: Stated[bool]{Set: true},
	ZeroDataRetention: new(false), EndToEndEncrypted: new(false), TEE: new(false), TEEVerified: new(false),
	SharedWith: []string{HostingUnknown}, Certifications: []string{},
}

func isTrue(value *bool) bool  { return value != nil && *value }
func isFalse(value *bool) bool { return value != nil && !*value }

// toolWire is the format in which a route names its hosted tools, which decides the tools that it
// can run and the meters that it charges.
type toolWire int

const (
	toolWireOpenAI toolWire = iota
	toolWireClaude
	toolWireGemini
)

func (w toolWire) String() string {
	switch w {
	case toolWireClaude:
		return "Claude's wire"
	case toolWireGemini:
		return "Gemini's wire"
	}
	return "OpenAI's wire"
}

// hostedToolMeters are the call meters that hosted tools charge, on every wire.
var hostedToolMeters = []string{
	meterAnthropicWebSearchCalls, MeterAzureWebSearchCalls, MeterGoogleSearchCalls,
	meterOpenAIResponsesWebSearchCalls, meterOpenAIResponsesWebSearchPreviewCalls,
	meterOpenAIResponsesWebSearchPreviewNonReasoningCalls, meterOpenAIResponsesFileSearchCalls,
	MeterGoogleEnterpriseWebSearchCalls, MeterGoogleMapsCalls, MeterGoogleVertexAISearchCalls,
}

// webSearchMeters returns the call meters that a provider charges web search on: one of each wire's
// own, and one of Azure's for OpenAI's wire, whatever web search tool a request declares.
func webSearchMeters(providerID string, wire toolWire) []string {
	switch {
	case wire == toolWireClaude:
		return []string{meterAnthropicWebSearchCalls}
	case wire == toolWireGemini:
		return []string{MeterGoogleSearchCalls}
	case providerID == "azure":
		return []string{MeterAzureWebSearchCalls}
	}
	return []string{
		meterOpenAIResponsesWebSearchCalls,
		meterOpenAIResponsesWebSearchPreviewCalls,
		meterOpenAIResponsesWebSearchPreviewNonReasoningCalls,
	}
}

// validateHostedTools checks a deployment's tools on one route: each is known, sets only facts that
// it can make worse and lists only certifications of the route, web search prices exactly the call
// meters of webSearch and file search OpenAI's, so no call bills at zero, and nothing else prices
// them.
// An advisor's tokens bill at the prices of its model's own deployment.
// Code interpreter, a hosted shell and image generation price nothing, so each serves only customers' own
// credentials and bills its tokens alone: the provider bills the time of containers and the tokens of the image model
// to the account, which no reply reports whole, and the offer's notes say how much.
// Gemini's wire runs Google Search, URL context, code execution and file search, which bill their
// tokens alone, Web Grounding for Enterprise and Grounding with Google Maps, which bill each of their
// queries on a meter of their own (captures google-cloud/generate-content-grounding-tools and
// google-cloud/generate-content-tool-combination), and grounding with a data store, which bills each
// request that sends it (capture google-cloud/generate-content-data-store).
// validateLocations checks the tools' locations.
func validateHostedTools(owner string, wire toolWire, webSearch []string, route compiledDeploymentRoute, deployment Pricing) error {
	for tool, offer := range route.HostedTools {
		if hostedToolRank(tool) < 0 {
			return fmt.Errorf("%s offers unknown hosted tool %q", owner, tool)
		}
		if err := validateOfferVersions(tool, wire, offer.Versions); err != nil {
			return fmt.Errorf("%s %w", owner, err)
		}
		effect := offer.DataHandling
		if !certificationsInOrder(effect.Certifications) || !allIn(effect.Certifications, route.DataHandling.Certifications) {
			return fmt.Errorf("%s has an invalid list of certifications that cover %s", owner, tool)
		}
		if effect.RetentionDays.Set && effect.RetentionDays.Value != nil && *effect.RetentionDays.Value < 0 ||
			isFalse(effect.TrainingUse.Value) || isTrue(effect.ZeroDataRetention) || isTrue(effect.EndToEndEncrypted) ||
			isTrue(effect.TEE) || isTrue(effect.TEEVerified) {
			return fmt.Errorf("%s has %s data handling that would improve the deployment's", owner, tool)
		}
		var meters []string
		switch tool {
		case HostedToolWebSearch:
			meters = webSearch
		case HostedToolFileSearch:
			switch wire {
			case toolWireOpenAI:
				meters = []string{meterOpenAIResponsesFileSearchCalls}
			case toolWireClaude:
				return fmt.Errorf("%s offers file search on %s, which has none", owner, wire)
			}
		case HostedToolCodeInterpreter:
			// On Claude's wire it is Anthropic's code execution, and on Gemini's Google's.
		case HostedToolShell:
			if wire != toolWireOpenAI {
				return fmt.Errorf("%s offers a hosted shell on %s, which has none", owner, wire)
			}
		case HostedToolImageGeneration:
			if wire != toolWireOpenAI {
				return fmt.Errorf("%s offers image generation on %s, which has none", owner, wire)
			}
		case HostedToolAdvisor:
			if wire != toolWireClaude {
				return fmt.Errorf("%s offers an advisor on %s, which has none", owner, wire)
			}
		case HostedToolMCP:
			if wire == toolWireGemini {
				return fmt.Errorf("%s offers remote MCP on %s, which has none", owner, wire)
			}
		case HostedToolEnterpriseWebSearch, HostedToolGoogleMaps, HostedToolVertexAISearch:
			if wire != toolWireGemini {
				return fmt.Errorf("%s offers %s on %s, which has none", owner, tool, wire)
			}
			switch tool {
			case HostedToolEnterpriseWebSearch:
				meters = []string{MeterGoogleEnterpriseWebSearchCalls}
			case HostedToolGoogleMaps:
				meters = []string{MeterGoogleMapsCalls}
			case HostedToolVertexAISearch:
				meters = []string{MeterGoogleVertexAISearchCalls}
			}
		}
		for _, meter := range meters {
			if len(offer.Pricing[meter]) == 0 {
				return fmt.Errorf("%s offers %s without a price for %s", owner, tool, meter)
			}
		}
		if len(offer.Pricing) != len(meters) {
			return fmt.Errorf("%s prices %s on a meter that it does not bill", owner, tool)
		}
	}
	for _, meter := range hostedToolMeters {
		if len(deployment[meter]) > 0 {
			return fmt.Errorf("%s prices %s, which only a hosted tool on its wire charges", owner, meter)
		}
	}
	return nil
}

// validateOfferVersions checks the versions that an offer lists. Claude's web search, web fetch and
// code execution list those that the route runs, oldest first, from the basic version, Claude's MCP
// connector lists its connector versions the same way, and every other offer lists none. A catalog can
// list a version that this release does not know, which then runs with a customer's own credential
// alone (newVersionsRefusal).
func validateOfferVersions(tool HostedTool, wire toolWire, versions []string) error {
	if wire == toolWireClaude && tool == HostedToolMCP {
		if len(versions) == 0 || versions[0] != ClaudeMCPConnectorVersions[0] {
			return fmt.Errorf("lists the versions of %s that it runs from %s", tool, ClaudeMCPConnectorVersions[0])
		}
		for i, version := range versions {
			date, dated := strings.CutPrefix(version, "mcp-client-")
			if _, err := time.Parse(time.DateOnly, date); !dated || err != nil || i > 0 && version <= versions[i-1] {
				return fmt.Errorf("lists the versions of %s out of order or with %q", tool, version)
			}
		}
		return nil
	}
	known := ClaudeToolVersions[tool]
	if wire != toolWireClaude || len(known) == 0 {
		if len(versions) > 0 {
			return fmt.Errorf("lists versions of %s, which a request on %s does not name", tool, wire)
		}
		return nil
	}
	if len(versions) == 0 || versions[0] != known[0] {
		return fmt.Errorf("lists the versions of %s that it runs from %s", tool, known[0])
	}
	kind := strings.TrimSuffix(known[0], ClaudeToolDate(known[0]))
	for i, version := range versions {
		if !strings.HasPrefix(version, kind) || ClaudeToolDate(version) == "" || i > 0 && version <= versions[i-1] {
			return fmt.Errorf("lists the versions of %s out of order or with %q", tool, version)
		}
	}
	return nil
}

// geminiOwnTools are the tools of generateContent that run the hosted tools on Gemini's wire.
var geminiOwnTools = map[HostedTool]string{
	HostedToolWebSearch:           geminiprovider.OwnToolSearch,
	HostedToolEnterpriseWebSearch: geminiprovider.OwnToolEnterpriseSearch,
	HostedToolGoogleMaps:          geminiprovider.OwnToolMaps,
	HostedToolWebFetch:            geminiprovider.OwnToolURLContext,
	HostedToolCodeInterpreter:     geminiprovider.OwnToolCodeExecution,
	HostedToolVertexAISearch:      geminiprovider.OwnToolRetrieval,
	HostedToolFileSearch:          geminiprovider.OwnToolFileSearch,
}

// GeminiOwnTool names the tool of generateContent that runs a hosted tool.
func GeminiOwnTool(tool HostedTool) (string, bool) {
	name, ok := geminiOwnTools[tool]
	return name, ok
}

// HostedToolOfGemini is the hosted tool that a tool of generateContent runs.
func HostedToolOfGemini(name string) HostedTool {
	for tool, own := range geminiOwnTools {
		if own == name {
			return tool
		}
	}
	return ""
}

// runsGemini reports whether the deployment runs Gemini, on Google Cloud or on Google AI Studio,
// whose generateContent runs Google Search, URL context and code execution.
func (d Deployment) runsGemini() bool {
	return d.RouteID == string(CoreProviderGoogleCloudGenerateContent) || d.RouteID == routeGoogleAIStudioGenerateContent
}

// withoutGeminiBuiltInTools takes the hosted tools that Gemini runs itself out of a request's tools and
// out of the tools that its tool_choice allows. Chat Completions cannot carry them, so the Gemini
// adapter writes those that the model may call into the generateContent body instead. Gemini's
// function calling mode names functions only, so nothing makes the model call one of its own tools. A
// choice that only they can meet gets an error, since the reply could come without the call.
func withoutGeminiBuiltInTools(params *schemas.ResponsesParameters) error {
	if params == nil {
		return nil
	}
	var own []string
	functions := make([]schemas.ResponsesTool, 0, len(params.Tools))
	for _, tool := range params.Tools {
		if geminiRunsTool(string(tool.Type)) {
			own = append(own, string(tool.Type))
		} else {
			functions = append(functions, tool)
		}
	}
	params.Tools = functions
	functionMeets := len(functions) > 0
	if choice := params.ToolChoice; choice != nil && choice.ResponsesToolChoiceStruct != nil {
		chosen := *choice.ResponsesToolChoiceStruct
		own, functionMeets = nil, false
		if chosen.Type == schemas.ResponsesToolChoiceTypeAllowedTools {
			allowed := make([]schemas.ResponsesToolChoiceAllowedToolDef, 0, len(chosen.Tools))
			for _, tool := range chosen.Tools {
				if geminiRunsTool(tool.Type) {
					own = append(own, tool.Type)
				} else {
					allowed = append(allowed, tool)
				}
			}
			chosen.Tools, functionMeets = allowed, len(allowed) > 0
			params.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &chosen}
		} else if geminiRunsTool(string(chosen.Type)) {
			own = append(own, string(chosen.Type))
		}
	}
	if len(own) == 0 || functionMeets || !params.ToolChoice.IsForced() {
		return nil
	}
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Param: "tool_choice",
		Message: "Gemini cannot be forced to call " + strings.Join(own, " or ") +
			". Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."}
}

// geminiRunsTool reports whether Gemini itself runs the tools of a type.
func geminiRunsTool(toolType string) bool {
	switch CanonicalResponsesToolType(toolType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview,
		schemas.ResponsesToolTypeWebFetch, schemas.ResponsesToolTypeCodeInterpreter, schemas.ResponsesToolTypeFileSearch,
		ResponsesToolTypeEnterpriseWebSearch, ResponsesToolTypeGoogleMaps, ResponsesToolTypeVertexAISearch:
		return true
	}
	return false
}

// addHostedTool adds tool to a list in canonical order, once.
func addHostedTool(tools []HostedTool, tool HostedTool) []HostedTool {
	if slices.Contains(tools, tool) {
		return tools
	}
	tools = append(tools, tool)
	slices.SortFunc(tools, func(a, b HostedTool) int { return hostedToolRank(a) - hostedToolRank(b) })
	return tools
}

// filterHostedTools keeps the candidates whose route runs every hosted tool that the request
// lists, at the version that it names, since the others refuse the tool's declaration, and lists
// the others as ruled out. Each kept one gets the deployment of the request's advisor. The tools'
// data handling is for policies to weigh.
func filterHostedTools(selections []routingSelection, use hostedToolUse, trace *routingTrace) ([]routingSelection, []ruledOut, error) {
	if len(use.listed) == 0 {
		return selections, nil, nil
	}
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		selection.deployment.Advisor = selection.deployment.advisor(use.advisor)
		missing := selection.deployment.missingHostedTools(selection.provider, use)
		if len(missing) == 0 {
			kept = append(kept, selection)
			continue
		}
		removed = append(removed, ruledOut{selection, hostedToolsUnavailable(use.names(), true)})
		if trace != nil {
			trace.remove(RemovedCandidate{
				Reason: RemovedHostedTool, Provider: selection.provider, Deployment: selection.deployment.ID,
				Model: selection.deployment.ModelID, Tools: missing,
			})
		}
	}
	if len(kept) == 0 {
		return nil, nil, hostedToolsUnavailable(use.names(), false)
	}
	return kept, removed, nil
}

// missingHostedTools names each hosted tool of a request that the deployment does not run: a tool
// that its route lacks, or the version of one of Claude's that its offer does not list. A
// version newer than this release runs where the offer lists the newest version that the release
// knows, since a hosting that runs Anthropic's latest versions is the one that runs a newer one.
func (d Deployment) missingHostedTools(provider schemas.ModelProvider, use hostedToolUse) []string {
	var missing []string
	for _, tool := range use.listed {
		offer, offered := d.HostedTools[tool]
		version, named := use.versions[tool]
		switch tool {
		case HostedToolToolSearch:
			// Claude alone runs the kinds of search that a request names in Claude's words.
			if !d.searchesTools(provider) || named && !d.UsesClaudeWire(provider) {
				missing = append(missing, cmp.Or(version, string(tool)))
			}
			continue
		case HostedToolPrograms:
			if !d.Capabilities.ProgrammaticToolCalling {
				missing = append(missing, string(tool))
			}
			continue
		}
		known := ClaudeToolVersions[tool]
		switch {
		case !offered:
			missing = append(missing, string(tool))
		case tool == HostedToolAdvisor && d.Advisor == nil:
			missing = append(missing, use.advisorName())
		// An offer with versions is Claude's connector, and one that lacks the listing version
		// takes neither a listing nor a pinned list.
		case tool == HostedToolMCP && use.mcpToolListing && len(offer.Versions) > 0 && !offer.RunsMCPToolListing():
			missing = append(missing, ClaudeMCPToolListingVersion)
		case named && !slices.Contains(offer.Versions, version) &&
			!(!slices.Contains(known, version) && slices.Contains(offer.Versions, known[len(known)-1])):
			missing = append(missing, version)
		}
	}
	return missing
}

// searchesTools reports whether the deployment's provider searches a request's deferred tools itself.
func (d Deployment) searchesTools(provider schemas.ModelProvider) bool {
	return d.Capabilities.ToolSearch && runsToolSearch(provider, d.UsesClaudeWire(provider))
}

// SearchesTools reports the same of a model of the active catalog at a provider that core names. Each model that
// takes a tool search takes one at every provider that runs it (captures openai/tool-search-models and
// azure/tool-search-models).
func SearchesTools(provider schemas.ModelProvider, modelID string) bool {
	state := activeState()
	return state != nil && state.searchedModels[modelID] && runsToolSearch(provider, state.graph.Models[modelID].AuthorID == "anthropic")
}

// runsToolSearch reports whether a provider runs a tool search of its own. Bedrock and Google Cloud run OpenAI's
// models with a search that the client runs, and none of their own:
// https://docs.cloud.google.com/gemini/platform/models/partner-models/openai (read December 27, 2026).
func runsToolSearch(provider schemas.ModelProvider, claude bool) bool {
	return claude || provider == schemas.OpenAI || provider == schemas.Azure
}

// searchedModels lists the models that take a tool search on any of their deployments.
func searchedModels(graph compiledGraph) map[string]bool {
	searched := map[string]bool{}
	for _, deployment := range graph.Deployments {
		for _, route := range deployment.Routes {
			if route.Capabilities.ToolSearch {
				searched[deployment.ModelID] = true
			}
		}
	}
	return searched
}

// newVersionsRefusal is the error for a request that names a version of one of Claude's tools which
// this build does not know and that only Stogas's own credentials could serve. Stogas pays for their
// calls, so they run only the versions that ClaudeToolVersions lists, whose prices and data
// handling the catalog states.
func newVersionsRefusal(versions []string) APIError {
	var known []string
	for _, tool := range HostedTools {
		if listed := ClaudeToolVersions[tool]; len(listed) > 0 {
			known = append(append(known, string(tool)), listed...)
		}
	}
	return APIError{
		Code: ErrUnsupportedTool.Code, StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "tools",
		Message: strings.Join(versions, ", ") + " runs only with your own provider credential. Add one, or name one of " + strings.Join(known, ", ") + ".",
	}
}

// hostedToolsUnavailable is the error for a request whose hosted tools no candidate runs, or,
// for credentials, no candidate that the request's credentials reach.
func hostedToolsUnavailable(names []string, credentials bool) APIError {
	subject, fix := "No deployment for this request runs ", "choose another model."
	if credentials {
		subject, fix = "No deployment that your credentials reach runs ", "check each credential's Region, hostings, model access, account options and Azure deployments."
	}
	message := subject + names[0] + ". Remove the tool or " + fix
	if len(names) > 1 {
		message = subject + "all of " + strings.Join(names, ", ") + ". Remove a tool or " + fix
	}
	return APIError{Code: ErrUnsupportedTool.Code, StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message, Param: "tools"}
}

// HostedToolOf reads a Responses tool as the hosted tool that it runs, if it runs one: by its type,
// versioned or not, and for a shell by its environment. OpenAI runs a shell in a container, and
// the client runs one in a local environment or where the tool names none.
func HostedToolOf(tool map[string]json.RawMessage) (HostedTool, bool) {
	switch CanonicalResponsesToolType(rawStringValue(tool["type"])) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview:
		return HostedToolWebSearch, true
	case schemas.ResponsesToolTypeWebFetch:
		return HostedToolWebFetch, true
	case schemas.ResponsesToolTypeMCP:
		return HostedToolMCP, true
	case schemas.ResponsesToolTypeFileSearch:
		return HostedToolFileSearch, true
	case schemas.ResponsesToolTypeImageGeneration:
		return HostedToolImageGeneration, true
	case schemas.ResponsesToolTypeAdvisor:
		return HostedToolAdvisor, true
	case ResponsesToolTypeEnterpriseWebSearch:
		return HostedToolEnterpriseWebSearch, true
	case ResponsesToolTypeGoogleMaps:
		return HostedToolGoogleMaps, true
	case ResponsesToolTypeVertexAISearch:
		return HostedToolVertexAISearch, true
	case schemas.ResponsesToolTypeCodeInterpreter:
		return HostedToolCodeInterpreter, true
	case schemas.ResponsesToolTypeShell:
		environment, _ := rawObjectValue(tool["environment"])
		if kind := rawStringValue(environment["type"]); kind != "" && kind != "local" {
			return HostedToolShell, true
		}
	case schemas.ResponsesToolTypeToolSearch:
		if rawStringValue(tool["execution"]) != schemas.ToolSearchExecutionClient {
			return HostedToolToolSearch, true
		}
	case schemas.ResponsesToolTypeProgrammaticToolCalling:
		return HostedToolPrograms, true
	}
	return "", false
}

// The allowed_callers of a tool that serve programs (HostedToolPrograms). Claude's web tools name Claude's own code there
// (WebToolLetsCodeCall).
const (
	callerModel   = "direct"
	callerProgram = "programmatic"
)

// onlyProgramsCall reports whether the model reaches a tool from a program alone.
func onlyProgramsCall(tool map[string]json.RawMessage) bool {
	callers, _ := rawStringListValue(tool["allowed_callers"])
	return slices.Contains(callers, callerProgram) && !slices.Contains(callers, callerModel)
}

// ClaudeMCPConnectorVersions lists the versions of Claude's MCP connector that the gateway sends,
// oldest first: the anthropic-beta values that name them. From ClaudeMCPToolListingVersion on, a
// reply starts with the tools that each server lists (mcp_tool_listing), a request takes that
// block back, and a toolset can pin its tools, none of which the older version takes (capture
// anthropic/mcp-tool-listing). Reviewed 2026-12-08:
// https://platform.claude.com/docs/en/agents-and-tools/mcp-connector
var ClaudeMCPConnectorVersions = []string{"mcp-client-2025-11-20", ClaudeMCPToolListingVersion}

const ClaudeMCPToolListingVersion = "mcp-client-2026-09-15"

// RunsMCPToolListing reports whether Claude's connector on the offer's route writes and takes
// back the tools that a server lists.
func (o HostedToolOffer) RunsMCPToolListing() bool {
	return slices.Contains(o.Versions, ClaudeMCPToolListingVersion)
}

// ClaudeToolVersions lists the versions of Claude's web search, web fetch and code execution that the
// gateway sends, oldest first. The first is the basic version, which the unversioned name gets. A request
// never runs another version than the one it names, and one that the list lacks runs only with a
// customer's credential (newVersionsRefusal). Reviewed 2026-12-29:
// https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool#:~:text=Three%20versions%20of%20the%20web%20search%20tool%20are%20available,
// https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-fetch-tool#:~:text=The%20latest%20web%20fetch%20tool%20version,web_fetch_20260318
// and https://platform.claude.com/docs/en/agents-and-tools/tool-use/code-execution-tool
var ClaudeToolVersions = map[HostedTool][]string{
	HostedToolWebSearch:       {"web_search_20250305", "web_search_20260209", "web_search_20260318"},
	HostedToolWebFetch:        {"web_fetch_20250910", "web_fetch_20260209", "web_fetch_20260309", "web_fetch_20260318"},
	HostedToolCodeInterpreter: {"code_execution_20250825", ClaudeCodeCaller, "code_execution_20260521"},
}

// anthropicAdvisorToolType is the only version of Claude's advisor, and the one that core sends. Reviewed
// 2026-12-29: https://platform.claude.com/docs/en/agents-and-tools/tool-use/advisor-tool
const anthropicAdvisorToolType = "advisor_20260301"

// ClaudeCodeCaller is the caller that a Claude web tool names to let code execution call it.
const ClaudeCodeCaller = "code_execution_20260120"

// claudeCodeCallerDate is the first version date of Claude's web tools that lets code call the
// tool unless the tool says otherwise.
const claudeCodeCallerDate = "20260209"

// ClaudeToolDate is the version date in the type of Claude's web search, web fetch or code execution, such
// as 20260209, or "" for an unversioned name and any other type. OpenAI writes its dates with
// underscores, so its types have none.
func ClaudeToolDate(rawType string) string {
	for _, prefix := range []string{"web_search_", "web_fetch_", "code_execution_"} {
		if date, ok := strings.CutPrefix(rawType, prefix); ok && len(date) == 8 && strings.Trim(date, "0123456789") == "" {
			return date
		}
	}
	return ""
}

// WebToolLetsCodeCall reports whether a web search or web fetch tool lets code that Claude writes
// call it, which Anthropic names dynamic filtering: the tool lists a caller other than direct, or
// it lists none and its version is of February 2026 or later, whose default is code execution.
// Anthropic then adds code execution to the request, whose container keeps what it processed, so
// the request also runs HostedToolCodeInterpreter.
func WebToolLetsCodeCall(tool map[string]json.RawMessage) bool {
	rawType := rawStringValue(tool["type"])
	switch CanonicalResponsesToolType(rawType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebFetch:
	default:
		return false
	}
	if raw := tool["allowed_callers"]; rawJSONValueSet(raw) {
		callers, _ := rawjson.Array(raw)
		return slices.ContainsFunc(callers, func(caller json.RawMessage) bool { return rawStringValue(caller) != callerModel })
	}
	return ClaudeToolDate(rawType) >= claudeCodeCallerDate
}

// hostedCallTool reads an input item as a step of a hosted tool, if it is one: a call, the output of
// a hosted shell, or the approval of a call and the request for it. shells holds the call IDs of the
// input's hosted shell calls (hostedShellCalls).
func hostedCallTool(item *schemas.ResponsesMessage, shells map[string]bool) (HostedTool, bool) {
	if item.Type == nil {
		return "", false
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeWebSearchCall:
		return HostedToolWebSearch, true
	case schemas.ResponsesMessageTypeWebFetchCall:
		return HostedToolWebFetch, true
	case schemas.ResponsesMessageTypeFileSearchCall:
		return HostedToolFileSearch, true
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		return HostedToolCodeInterpreter, true
	case schemas.ResponsesMessageTypeImageGenerationCall:
		return HostedToolImageGeneration, true
	case schemas.ResponsesMessageTypeAdvisorCall:
		return HostedToolAdvisor, true
	case schemas.ResponsesMessageTypeMCPCall, schemas.ResponsesMessageTypeMCPApprovalRequest, schemas.ResponsesMessageTypeMCPApprovalResponses:
		return HostedToolMCP, true
	case schemas.ResponsesMessageTypeShellCall, schemas.ResponsesMessageTypeShellCallOutput:
		if call := item.ResponsesToolMessage; call != nil && call.CallID != nil && shells[*call.CallID] {
			return HostedToolShell, true
		}
	case schemas.ResponsesMessageTypeToolSearchCall, schemas.ResponsesMessageTypeToolSearchOutput:
		return HostedToolToolSearch, !item.IsClientToolSearchItem()
	}
	return "", false
}

// hostedShellCalls returns the call IDs of the input's shell calls that ran in a container, which
// their outputs name.
func hostedShellCalls(input []schemas.ResponsesMessage) map[string]bool {
	var shells map[string]bool
	for index := range input {
		item := &input[index]
		if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeShellCall || item.ResponsesToolMessage == nil ||
			item.ResponsesToolMessage.CallID == nil || item.ResponsesShellCall == nil || item.Environment == nil {
			continue
		}
		if kind := item.Environment.Type; kind != "" && kind != "local" {
			if shells == nil {
				shells = make(map[string]bool)
			}
			shells[*item.ResponsesToolMessage.CallID] = true
		}
	}
	return shells
}

// readsHostedCall reports whether the deployment takes back an earlier step of a hosted tool. Only
// a route that runs the tool takes its steps, and only in the form that its provider reads: OpenAI
// takes web searches with their IDs (openAIWebSearchCallID), file searches with results of its own
// files, every call of its own code interpreter and of a hosted shell, with the shell's outputs, and every step of
// an MCP server, Claude's too (capture openai/mcp-history-without-server); Claude takes the calls of
// its own tools with their results (claudeReadsResult), and each call that it left unrun, where its
// result comes later in the input or the request runs it (waitingCalls). A file search without its
// results names a stored reply's search, whose results OpenAI would read where no input check can,
// and which it refuses when the reply was not stored (capture openai/file-search). It also refuses a
// result without the ID of its file, which none of Gemini's has (capture openai/file-search-replay).
// An image is read by its ID, where the provider's account keeps it. The steps that the deployment
// does not read go, as reasoning that it does not read goes.
func (r *ResolvedRequest) readsHostedCall(item *schemas.ResponsesMessage, tool HostedTool) bool {
	switch tool {
	case HostedToolImageGeneration:
		return r.Deployment.keepsProviderState(r.Provider, r.Route)
	case HostedToolToolSearch:
		// Each search names the tools that it loaded in its author's own form.
		if searched := item.ID != nil && strings.HasPrefix(*item.ID, claudeCallID); searched != r.UsesClaudeWire() {
			return false
		}
		if !r.UsesClaudeWire() {
			return r.RunsOpenAIModel() && r.WireRoute() == RouteResponses
		}
		_, answered := anthropicprovider.ServerCallBlocks(item)
		return !r.claudeLost(*item.ID) && (!answered || claudeReadsResult(item.ResponsesToolMessage, tool))
	}
	call := item.ResponsesToolMessage
	if _, runs := r.Deployment.HostedTools[tool]; !runs || call == nil {
		return false
	}
	switch {
	case r.UsesClaudeWire():
		if item.ID == nil || r.claudeLost(*item.ID) {
			return false
		}
		// A call that code execution made names that call, which only a deployment that runs
		// code execution takes back.
		if call.Caller != nil && call.Caller.Type != "direct" {
			if _, runs := r.Deployment.HostedTools[HostedToolCodeInterpreter]; !runs || r.claudeLost(codeCallerID(item)) {
				return false
			}
		}
		// Claude runs each MCP call without asking, so it has no approvals.
		asked, answered := anthropicprovider.ServerCallBlocks(item)
		return (asked || answered) && (!answered || claudeReadsResult(call, tool))
	case r.RunsOpenAIModel() && r.WireRoute() == RouteResponses:
		switch tool {
		case HostedToolFileSearch:
			search := call.ResponsesFileSearchToolCall
			return search != nil && search.Results != nil &&
				!slices.ContainsFunc(search.Results, func(found schemas.ResponsesFileSearchToolCallResult) bool { return found.FileID == nil })
		case HostedToolWebSearch:
			return item.ID != nil && openAIWebSearchCallID(*item.ID)
		case HostedToolCodeInterpreter:
			// OpenAI refuses a run without its container (capture openai/container-replay), and Gemini's
			// runs have none. Claude's code execution names its own tool.
			return call.ResponsesCodeInterpreterToolCall != nil && call.ResponsesCodeInterpreterToolCall.ContainerID != "" &&
				(call.ResponsesCodeExecutionCall == nil || call.ResponsesCodeExecutionCall.ToolName == "")
		case HostedToolShell, HostedToolMCP:
			return true
		}
	}
	return false
}

// openAIWebSearchCallID reports whether core sends a web search call to OpenAI with its ID: ws_ and
// more than digits. OpenAI takes any ID that begins with ws, even one that it never issued, and
// refuses another, such as Claude's (testdata/provider/openai/web-search-call-replay.json). Core
// sends any other call without its ID and status, because Gemini's calls take ws_ and a number
// (isNativeWebSearchCall), and no recording shows OpenAI taking that form.
func openAIWebSearchCallID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "ws_")
	return ok && strings.Trim(suffix, "0123456789") != ""
}

// Anthropic's bash, text editor and memory tools are functions whose schema Claude already knows. A
// request declares one by its dated type and fixed name, Claude calls it by that name with JSON
// arguments, and the client runs it and returns the result as for any function. These versions
// are the ones that every listed Claude model takes.
//
// A toolset is one entry for many such functions, with which Claude uses the client's computer or
// browser. Each call names the function, such as left_click, and its toolset, which the result repeats
// (capture anthropic/memory-and-toolsets). Only a Messages request holds one, because no other
// interface has a place for the toolset of a call.
const (
	AnthropicBashToolType        = "bash_20250124"
	AnthropicTextEditorToolType  = "text_editor_20250728"
	AnthropicMemoryToolType      = "memory_20250818"
	AnthropicComputerToolsetType = "computer_toolset_20260801"
	AnthropicBrowserToolsetType  = "browser_toolset_20260801"
)

// AnthropicClientToolName returns the name that Anthropic fixes for one of its client tools, and for a
// toolset the name that its calls carry.
func AnthropicClientToolName(rawType string) (string, bool) {
	switch strings.TrimSpace(rawType) {
	case AnthropicBashToolType:
		return "bash", true
	case AnthropicTextEditorToolType:
		return "str_replace_based_edit_tool", true
	case AnthropicMemoryToolType:
		return "memory", true
	case AnthropicComputerToolsetType:
		return "computer", true
	case AnthropicBrowserToolsetType:
		return "browser", true
	}
	return "", false
}

// clientToolName is the name by which policies and records know a function or custom tool that a request
// declares, which for one of Anthropic's client tools is the name that Anthropic fixes.
func clientToolName(tool map[string]json.RawMessage) string {
	fixed, _ := AnthropicClientToolName(rawStringValue(tool["type"]))
	return cmp.Or(fixed, rawStringValue(tool["name"]))
}

// CanonicalResponsesToolType names a versioned tool type, such as web_search_20250305, by the
// stable behavior it runs. Anthropic's client tools read as functions.
func CanonicalResponsesToolType(rawType string) schemas.ResponsesToolType {
	toolType := schemas.ResponsesToolType(strings.TrimSpace(rawType))
	if _, ok := AnthropicClientToolName(string(toolType)); ok {
		return schemas.ResponsesToolTypeFunction
	}
	switch {
	case toolType == schemas.ResponsesToolTypeWebSearchPreview:
		return toolType
	case strings.HasPrefix(string(toolType), "web_search_preview"):
		return schemas.ResponsesToolTypeWebSearchPreview
	case toolType == schemas.ResponsesToolTypeWebSearch:
		return toolType
	case strings.HasPrefix(string(toolType), "web_search"):
		return schemas.ResponsesToolTypeWebSearch
	case strings.HasPrefix(string(toolType), "web_fetch"):
		return schemas.ResponsesToolTypeWebFetch
	case strings.HasPrefix(string(toolType), "code_execution"):
		return schemas.ResponsesToolTypeCodeInterpreter
	case toolType == anthropicAdvisorToolType:
		return schemas.ResponsesToolTypeAdvisor
	case schemas.ToolSearchVariantName(string(toolType)) != "":
		return schemas.ResponsesToolTypeToolSearch
	// OpenAI's computer tool is computer, and Anthropic's dated computer tools read as OpenAI's
	// retired preview.
	case toolType == schemas.ResponsesToolTypeComputer:
		return toolType
	case strings.HasPrefix(string(toolType), "computer") && toolType != schemas.ResponsesToolTypeComputerUsePreview:
		return schemas.ResponsesToolTypeComputerUsePreview
	default:
		return toolType
	}
}

// SelectsHostedTool reports whether a tool_choice entry of this type selects a tool that the
// provider runs. A shell is hosted where the request lists one that runs in a container, and a tool
// search where it lists one that the client does not run.
func SelectsHostedTool(rawBody map[string]json.RawMessage, rawType string) bool {
	switch CanonicalResponsesToolType(rawType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch,
		schemas.ResponsesToolTypeMCP, schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeCodeInterpreter,
		schemas.ResponsesToolTypeImageGeneration, schemas.ResponsesToolTypeAdvisor, ResponsesToolTypeEnterpriseWebSearch,
		ResponsesToolTypeGoogleMaps, ResponsesToolTypeVertexAISearch, schemas.ResponsesToolTypeProgrammaticToolCalling:
		return true
	case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeToolSearch:
		tools, _ := rawjson.Array(rawBody["tools"])
		for _, rawTool := range tools {
			if tool, ok := rawObjectValue(rawTool); ok && CanonicalResponsesToolType(rawStringValue(tool["type"])) == CanonicalResponsesToolType(rawType) {
				if _, hosted := HostedToolOf(tool); hosted {
					return true
				}
			}
		}
	}
	return false
}

// LimitingToolChoice returns a request's tool_choice as it limits the calls of the reply. A choice
// of a tool that the provider runs binds only the first call: the model goes on after its result
// and can call every other tool (captures anthropic/tool-choice and openai/named-tool-choice), so
// it limits the reply as required does.
func LimitingToolChoice(rawBody map[string]json.RawMessage) json.RawMessage {
	choice := rawBody["tool_choice"]
	if object, ok := rawObjectValue(choice); ok && SelectsHostedTool(rawBody, rawStringValue(object["type"])) {
		return json.RawMessage(`"required"`)
	}
	return choice
}

// AllowedTools is a tool_choice of type allowed_tools: the tools that the model may call, and
// whether it must call one of them, which is the mode required.
type AllowedTools struct {
	Mode  string
	Tools []map[string]json.RawMessage
}

// ReadAllowedTools reads a tool_choice of type allowed_tools, and returns nil for any other. Its
// members stand in the choice on Responses, and in an object of the choice's own name on Chat
// Completions. A list that is missing or malformed, which a request's checks refuse, reads as nil.
func ReadAllowedTools(choice map[string]json.RawMessage) *AllowedTools {
	if rawStringValue(choice["type"]) != string(schemas.ResponsesToolChoiceTypeAllowedTools) {
		return nil
	}
	if members, ok := rawObjectValue(choice[string(schemas.ChatToolChoiceTypeAllowedTools)]); ok && members != nil {
		choice = members
	}
	allowed := &AllowedTools{Mode: rawStringValue(choice["mode"])}
	entries, err := rawjson.Array(choice["tools"])
	if err != nil {
		return allowed
	}
	allowed.Tools = make([]map[string]json.RawMessage, len(entries))
	for index, entry := range entries {
		allowed.Tools[index], _ = rawObjectValue(entry)
	}
	return allowed
}

// ForcesToolCall reports whether a tool_choice makes the model call a tool: required, a named tool,
// and a list of allowed tools only under the mode required.
func ForcesToolCall(choice json.RawMessage) bool {
	object, ok := rawObjectValue(choice)
	if !ok {
		return rawStringValue(choice) == string(schemas.ResponsesToolChoiceTypeRequired)
	}
	if allowed := ReadAllowedTools(object); allowed != nil {
		return allowed.Mode == string(schemas.ResponsesToolChoiceTypeRequired)
	}
	return object != nil
}

// EffectiveToolTypes lists the declared tool types that tool_choice leaves callable: none for
// "none", those that allowed_tools or a forced client tool names, and otherwise all of them.
func EffectiveToolTypes(rawBody map[string]json.RawMessage, declared []string) []string {
	choiceRaw := LimitingToolChoice(rawBody)
	if !rawJSONValueSet(choiceRaw) {
		return declared
	}
	trimmed := strings.TrimSpace(string(choiceRaw))
	if trimmed == "" {
		return declared
	}
	if trimmed[0] == '"' {
		if rawStringValue(choiceRaw) == "none" {
			return nil
		}
		return declared
	}
	choice, ok := rawObjectValue(choiceRaw)
	if !ok {
		return declared
	}
	if allowed := ReadAllowedTools(choice); allowed != nil {
		if allowed.Tools == nil {
			return declared
		}
		types := make([]schemas.ResponsesToolType, 0, len(allowed.Tools))
		for _, tool := range allowed.Tools {
			types = append(types, CanonicalResponsesToolType(rawStringValue(tool["type"])))
		}
		// A program calls the tools that allow it, whether the list names them or not (capture
		// openai/programmatic-tool-calling).
		if slices.Contains(types, schemas.ResponsesToolTypeProgrammaticToolCalling) {
			return declared
		}
		return matchingDeclaredResponsesToolTypes(declared, types)
	}
	return matchingDeclaredResponsesToolTypes(declared, []schemas.ResponsesToolType{CanonicalResponsesToolType(rawStringValue(choice["type"]))})
}

// rawObjectValue reads a JSON object as the gateway's request checks do: null reads as an empty
// object, and a repeated member name fails.
func rawObjectValue(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, true
	}
	object, err := rawjson.Object(raw)
	return object, err == nil
}

func matchingDeclaredResponsesToolTypes(declared []string, allowed []schemas.ResponsesToolType) []string {
	if len(allowed) == 0 {
		return nil
	}
	matches := []string{}
	seen := map[schemas.ResponsesToolType]bool{}
	for _, allowedType := range allowed {
		if allowedType == "" || seen[allowedType] {
			continue
		}
		seen[allowedType] = true
		for _, declaredType := range declared {
			if CanonicalResponsesToolType(declaredType) == allowedType {
				matches = append(matches, string(allowedType))
				break
			}
		}
	}
	return matches
}
