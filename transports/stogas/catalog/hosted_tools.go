package catalog

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// HostedTool is a tool that the provider, or a service that it calls, runs only when a request
// lists it.
type HostedTool string

const (
	HostedToolWebSearch HostedTool = "web_search"
	// HostedToolWebSearchCached is OpenAI's web search of pages that OpenAI holds already, which a request asks for with
	// external_web_access false. It sends nothing to the sites of the live web, so its data handling is its own.
	HostedToolWebSearchCached HostedTool = "web_search_cached"
	HostedToolWebFetch        HostedTool = "web_fetch"
	HostedToolMCP             HostedTool = "mcp"
	HostedToolFileSearch      HostedTool = "file_search"
	HostedToolCodeInterpreter HostedTool = "code_interpreter"
	HostedToolShell           HostedTool = "shell"
	HostedToolImageGeneration HostedTool = "image_generation"
	// Grounding with Google Maps, which only Gemini runs, and Web Grounding for Enterprise and
	// grounding with a data store of Agent Search, which it runs only on Google Cloud. OpenAI's
	// formats have no type for them, so a request names each by its ID, which is the name of
	// Google's field.
	HostedToolEnterpriseWebSearch HostedTool = "enterprise_web_search"
	HostedToolGoogleMaps          HostedTool = "google_maps"
	HostedToolVertexAISearch      HostedTool = "vertex_ai_search"
	// HostedToolUnknown stands in policies and records for a tool of a type that the gateway does not know, which only a
	// customer's own credential sends (unvetted). No route offers it.
	HostedToolUnknown HostedTool = "unknown"
	// HostedToolToolSearch searches the request's own tools for those that it defers, and
	// HostedToolPrograms runs programs that the model writes to call them, without a network or a
	// container. Both read nothing else, send nothing to anyone and cost only their tokens. So the
	// catalog offers them as capabilities (Capabilities.ToolSearch, where runsToolSearch, and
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
	HostedToolWebSearch, HostedToolWebSearchCached, HostedToolWebFetch, HostedToolMCP, HostedToolFileSearch, HostedToolCodeInterpreter,
	HostedToolShell, HostedToolImageGeneration, HostedToolEnterpriseWebSearch, HostedToolGoogleMaps, HostedToolVertexAISearch, HostedToolUnknown,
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
	// UnreportedCharges says that the provider bills the account for more than the tool's meters and
	// tokens, and that no reply reports it, so the gateway cannot count it.
	UnreportedCharges bool `json:"unreportedCharges,omitzero"`
}

// toolWire is the format in which a route names its hosted tools, which decides the tools that it
// can run and the meters that it charges.
type toolWire int

const (
	toolWireOpenAI toolWire = iota
	toolWireClaude
	toolWireGemini
	// toolWires counts them.
	toolWires
)

// toolWire is the format in which the deployment names its hosted tools.
func (d *Deployment) toolWire(provider schemas.ModelProvider) toolWire {
	switch {
	case d.UsesClaudeWire(provider):
		return toolWireClaude
	case d.runsGemini():
		return toolWireGemini
	}
	return toolWireOpenAI
}

// runsPrograms reports whether the model writes programs with OpenAI's tool (HostedToolPrograms). Claude's programs are
// the code of its code execution, which a tool names among its callers (ClaudeCodeCaller).
func (d *Deployment) runsPrograms(provider schemas.ModelProvider) bool {
	return d.Capabilities.ProgrammaticToolCalling && d.toolWire(provider) == toolWireOpenAI
}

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

// ChatSearchMeter returns the meter of a model that searches the web in every Chat Completions request, which its prices
// name, or "" for any other model.
func ChatSearchMeter(pricing Pricing) string {
	for _, meter := range []string{MeterOpenAIChatCompletionSearchModelCalls, MeterOpenAIChatCompletionSearchPreviewModelCalls} {
		if _, priced := pricing[meter]; priced {
			return meter
		}
	}
	return ""
}

// webSearchMeters returns the call meters that a provider charges a web search on: one of each wire's
// own, and one of Azure's for OpenAI's wire, whatever web search tool a request declares. OpenAI has
// a price for its web search and two for the older web_search_preview, which always reads the live
// web, so a search of cached pages has the first alone.
func webSearchMeters(providerID string, wire toolWire, tool HostedTool) []string {
	switch {
	case wire == toolWireClaude:
		return []string{meterAnthropicWebSearchCalls}
	case wire == toolWireGemini:
		return []string{MeterGoogleSearchCalls}
	case providerID == "azure":
		return []string{MeterAzureWebSearchCalls}
	case tool == HostedToolWebSearchCached:
		return []string{meterOpenAIResponsesWebSearchCalls}
	}
	return []string{
		meterOpenAIResponsesWebSearchCalls,
		meterOpenAIResponsesWebSearchPreviewCalls,
		meterOpenAIResponsesWebSearchPreviewNonReasoningCalls,
	}
}

// validateHostedTools checks a deployment's tools on one route: each is known, sets only facts that
// it can make worse and lists only certifications of the route, a web search prices exactly the call
// meters of webSearchMeters and file search OpenAI's, so no call bills at zero, and nothing else
// prices them.
// Code interpreter, a hosted shell and image generation price nothing, so each serves only customers' own
// credentials and bills its tokens alone: the provider bills the time of containers and the tokens of the image model
// to the account, which no reply reports whole (HostedToolOffer.UnreportedCharges).
// Gemini's wire runs Google Search, URL context, code execution and file search, which bill their
// tokens alone, Web Grounding for Enterprise and Grounding with Google Maps, which bill each of their
// queries on a meter of their own (captures google-cloud/generate-content-grounding-tools and
// google-cloud/generate-content-tool-combination), and grounding with a data store, which bills each
// request that sends it (capture google-cloud/generate-content-data-store).
// validateLocations checks the tools' locations.
func validateHostedTools(owner, providerID string, wire toolWire, route compiledDeploymentRoute, deployment *compiledDeployment) error {
	for tool, offer := range route.HostedTools {
		if hostedToolRank(tool) < 0 || tool == HostedToolUnknown {
			return fmt.Errorf("%s offers unknown hosted tool %q", owner, tool)
		}
		if err := validateOfferVersions(tool, wire, offer.Versions); err != nil {
			return fmt.Errorf("%s %w", owner, err)
		}
		effect := offer.DataHandling
		if !certificationsInOrder(effect.Certifications) || !allIn(effect.Certifications, deployment.DataHandling.Certifications) {
			return fmt.Errorf("%s has an invalid list of certifications that cover %s", owner, tool)
		}
		if effect.RetentionDays.Set && effect.RetentionDays.Value != nil && *effect.RetentionDays.Value < 0 ||
			isFalse(effect.TrainingUse.Value) || isTrue(effect.ZeroDataRetention) || isTrue(effect.EndToEndEncrypted) ||
			isTrue(effect.TEE) || isTrue(effect.TEEVerified) {
			return fmt.Errorf("%s has %s data handling that would improve the deployment's", owner, tool)
		}
		var meters []string
		switch tool {
		case HostedToolWebSearch, HostedToolWebSearchCached:
			if tool == HostedToolWebSearchCached && wire != toolWireOpenAI {
				return fmt.Errorf("%s offers a search that stays off the web on %s, which has none", owner, wire)
			}
			meters = webSearchMeters(providerID, wire, tool)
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
		if len(deployment.Pricing[meter]) > 0 {
			return fmt.Errorf("%s prices %s, which only a hosted tool on its wire charges", owner, meter)
		}
	}
	return nil
}

// validateOfferVersions checks the versions that an offer lists. Claude's web search, web fetch and
// code execution list those that the route runs, oldest first, from the basic version, Claude's MCP
// connector lists its connector versions the same way, and every other offer lists none. A catalog can
// list a version that this release does not know, which goes as a tool of an unknown type (unvetted).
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

// addHostedTool adds tool to a list in canonical order, once.
func addHostedTool(tools []HostedTool, tool HostedTool) []HostedTool {
	if slices.Contains(tools, tool) {
		return tools
	}
	tools = append(tools, tool)
	slices.SortFunc(tools, func(a, b HostedTool) int { return hostedToolRank(a) - hostedToolRank(b) })
	return tools
}

// SearchesTools reports whether a provider that core names searches the deferred tools of a request to a model of the
// active catalog itself. Each model that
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

// toolsUnavailable is the error for a request whose field asks for one of the named tools, which no candidate runs, or,
// for credentials, no candidate that the request's credentials reach.
func toolsUnavailable(names []string, field string, credentials bool) APIError {
	subject, fix := "No deployment for this request runs ", "choose another model."
	if credentials {
		subject, fix = "No deployment that your credentials reach runs ", "check each credential's Regions, hostings, model access, account options and Azure deployments."
	}
	return APIError{Code: ErrUnsupportedTool.Code, StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: field,
		Message: subject + strings.Join(names, " or ") + ", which " + field + " asks for. Change " + field + " or " + fix}
}

// errUnnamedImageModel refuses a tool_choice that asks Azure for an image, which it makes with a deployment that the tool
// does not name (toolNeed.unnamed).
var errUnnamedImageModel = APIError{Code: ErrUnsupportedTool.Code, StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "tools",
	Message: "On Azure, the model of an image_generation tool must name your deployment of an image model."}

// HostedToolOf reads a Responses tool as the hosted tool that it runs, if it runs one: by its type,
// versioned or not, and for a shell by its environment. OpenAI runs a shell in a container, and
// the client runs one in a local environment or where the tool names none.
func HostedToolOf(tool map[string]json.RawMessage) (HostedTool, bool) {
	switch CanonicalResponsesToolType(rawStringValue(tool["type"])) {
	case schemas.ResponsesToolTypeWebSearch:
		if rawJSONFalse(tool["external_web_access"]) {
			return HostedToolWebSearchCached, true
		}
		return HostedToolWebSearch, true
	case schemas.ResponsesToolTypeWebSearchPreview:
		return HostedToolWebSearch, true
	case schemas.ResponsesToolTypeWebFetch:
		return HostedToolWebFetch, true
	case schemas.ResponsesToolTypeMCP:
		return HostedToolMCP, true
	case schemas.ResponsesToolTypeFileSearch:
		return HostedToolFileSearch, true
	case schemas.ResponsesToolTypeImageGeneration:
		return HostedToolImageGeneration, true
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
		if written, _ := rawObjectValue(tool[asWrittenField]); written["environment"] != nil {
			environment, _ = rawObjectValue(written["environment"])
		}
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
