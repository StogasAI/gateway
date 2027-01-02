package stogas

import (
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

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
			return "", invalidRequest("'" + field + "' must be the name of your Azure deployment of an image model.")
		case first == "":
			first, name = field, named
		case named != name:
			return "", invalidRequest("'" + field + "' and '" + first + "' must be the same Azure deployment.")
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
