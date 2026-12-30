package stogas

import (
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// format is the adapter of the format that the deployment takes: Anthropic's for Claude, OpenAI's
// for the other models. Azure runs each step as that adapter does, so a priced feature that the
// format bills, such as Claude's web search, is billed on Azure too. Azure differs only where its
// methods below say so.
func (a AzureAdapter) format(state *State) Adapter {
	if state.Resolution.UsesClaudeWire() {
		return AnthropicAdapter(a)
	}
	return OpenAIFormatAdapter{OpenAIAdapter(a)}
}

// SanitizeRequest sends Claude neither speed nor inference_geo, which Anthropic's adapter sets for
// Anthropic's own API.
func (a AzureAdapter) SanitizeRequest(state *State) error {
	if !state.Resolution.UsesClaudeWire() {
		return a.format(state).SanitizeRequest(state)
	}
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	state.Resolution.ApplyProviderSamplingParameters()
	applyAnthropicResponsesToolCap(state)
	return nil
}

func (a AzureAdapter) EstimateHold(state *State) error {
	return a.format(state).EstimateHold(state)
}

func (a AzureAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	return a.format(state).IngestChunk(state, chunk)
}

func (a AzureAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	return a.format(state).IngestResponse(state, resp, bifrostErr)
}

func (a AzureAdapter) CalculateUpstreamCost(state *State) error {
	return a.format(state).CalculateUpstreamCost(state)
}

// azureImageDeploymentHeader names the customer's own deployment of an image model, on which Azure runs image
// generation (https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/responses).
const azureImageDeploymentHeader = "x-ms-oai-image-generation-deployment"

// azureImageDeployment is the deployment that the image generation tools of a request to Azure name in their model, as
// a request names its own. It fails for a tool that names none, or another one than the first, because the header holds
// one name. It is empty for a request without the tool and for every other provider.
func azureImageDeployment(resolution *catalog.ResolvedRequest) (string, error) {
	if resolution.Provider != schemas.Azure {
		return "", nil
	}
	first, name := "", ""
	for index, tool := range resolution.RawTools() {
		if hosted, _ := catalog.HostedToolOf(tool); hosted != catalog.HostedToolImageGeneration {
			continue
		}
		field, named := "tools["+strconv.Itoa(index)+"].model", rawString(tool["model"])
		switch {
		case first == "" && !azureDeploymentNamePattern.MatchString(named):
			return "", invalidRequest(field + " must name your Azure deployment of an image model")
		case first == "":
			first, name = field, named
		case named != name:
			return "", invalidRequest(field + " must name the same Azure deployment as " + first)
		}
	}
	return name, nil
}

// nameAzureImageDeployment moves that name into the header, the one place where Azure reads it (capture
// azure/image-generation).
func nameAzureImageDeployment(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest) {
	name, _ := azureImageDeployment(resolution)
	if name == "" {
		return
	}
	editExtraHeaders(ctx, func(headers map[string][]string) { headers[azureImageDeploymentHeader] = []string{name} })
	request.Params.Tools = slices.Clone(request.Params.Tools)
	for index := range request.Params.Tools {
		if tool := &request.Params.Tools[index]; tool.ResponsesToolImageGeneration != nil {
			tool.ResponsesToolImageGeneration = new(*tool.ResponsesToolImageGeneration)
			tool.ResponsesToolImageGeneration.Model = nil
		}
	}
}
