package catalog

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/awsname"
)

// validateDeploymentUpstreamSelector checks what selects a deployment at its provider. company is
// the provider's own, which runs a model that names no other hosting.
func validateDeploymentUpstreamSelector(deploymentID, providerID, company string, model compiledModel, deployment *compiledDeployment) error {
	selector, hosting := deployment.Upstream, deployment.Hosting
	if hosting == "" {
		return fmt.Errorf("deployment %s has no hosting", deploymentID)
	}
	// The provider's company and the hosting receive every request, so sharedWith lists only other
	// companies, once each and in order.
	shared := deployment.DataHandling.SharedWith
	if shared == nil || !slices.IsSorted(shared) || len(slices.Compact(slices.Clone(shared))) != len(shared) ||
		slices.Contains(shared, company) || slices.Contains(shared, hosting) {
		return fmt.Errorf("deployment %s has an invalid list of companies that requests are shared with", deploymentID)
	}
	for routeID := range deployment.Routes {
		if _, offered := offeredTiers(providerRoutes[routeID], selector.ModelFormat)[selector.ServiceTier]; !offered {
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
		return validateCloudSelector(deploymentID, providerID, company, model.AuthorID == "anthropic", deployment)
	default:
		return fmt.Errorf("deployment %s uses unsupported provider %s", deploymentID, providerID)
	}
	return nil
}

// validateChutesUpstreamSelector checks a Chutes deployment's selector. One that is encrypted end to
// end runs on Chutes, selected by its chute and GPU count. A standard one is hosted by an operator that
// Chutes does not name, and has no GPU count.
func validateChutesUpstreamSelector(deploymentID, company string, deployment *compiledDeployment) error {
	selector := deployment.Upstream
	if selector.ChuteID == "" || selector.InferenceGeo != "" || selector.Regions != nil || selector.ReasoningMode != "" ||
		selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
		return fmt.Errorf("deployment %s has an invalid Chutes upstream selector", deploymentID)
	}
	gpuCounted := selector.GPUCount != nil && *selector.GPUCount >= 1 && *selector.GPUCount <= 8
	// The gateway picks the encrypted path from endToEndEncrypted alone, so a Chutes deployment
	// that claims a TEE must be encrypted end to end, and a standard one names no operator.
	valid := deployment.DataHandling.TEE == deployment.DataHandling.EndToEndEncrypted
	if deployment.DataHandling.EndToEndEncrypted {
		valid = valid && gpuCounted && deployment.Hosting == company
	} else {
		valid = valid && selector.GPUCount == nil && deployment.Hosting == HostingUnknown
	}
	if !valid {
		return fmt.Errorf("deployment %s has an invalid Chutes upstream selector", deploymentID)
	}
	return nil
}

// claudeRoute reports whether a route takes Claude, over Anthropic's Messages API.
func claudeRoute(routeID string) bool { return providerRoutes[routeID].api == apiMessages }

func validateAzureUpstreamSelector(deploymentID string, deployment *compiledDeployment) error {
	selector := deployment.Upstream
	if selector.ChuteID != "" || selector.GPUCount != nil || selector.InferenceGeo != "" || selector.Regions != nil ||
		selector.ModelFormat == "" || strings.TrimSpace(selector.ModelVersion) == "" ||
		selector.DeploymentType == "" {
		return fmt.Errorf("deployment %s has an invalid Azure upstream selector", deploymentID)
	}
	for routeID := range deployment.Routes {
		if claudeRoute(routeID) != (selector.ModelFormat == "Anthropic") {
			return fmt.Errorf("deployment %s has an invalid Azure protocol route", deploymentID)
		}
	}
	return nil
}

// bedrockProfilePattern matches the ID of a Bedrock inference profile, which names its geography
// before the model's own ID.
var bedrockProfilePattern = regexp.MustCompile(`^(global|[a-z]{2})\.`)

// googleRegionPattern matches the name of a single Google Cloud region, such as us-east5.
var googleRegionPattern = regexp.MustCompile(`^[a-z]+-[a-z]+[1-9][0-9]?$`)

// GoogleRegion reports whether a location names a single Google Cloud region rather than the
// global endpoint or a multi-region.
func GoogleRegion(location string) bool {
	return googleRegionPattern.MatchString(location)
}

// validateCloudSelector checks a deployment on AWS or Google Cloud. inferenceGeo is the geography
// of a Bedrock deployment or the one Region that it runs in, Google's endpoint location, which
// Google's own deployments name as global, a multi-region or a single region, or Anthropic's
// inference geography, which is global or us, and which Anthropic's models before Claude 4.6 do
// not take.
func validateCloudSelector(deploymentID, providerID, company string, claude bool, deployment *compiledDeployment) error {
	selector, hosting := deployment.Upstream, deployment.Hosting
	if hosting != company && hosting != CompanyAnthropic {
		return fmt.Errorf("deployment %s has a hosting that %s does not sell", deploymentID, providerID)
	}
	bedrock := providerID == string(ProviderAWS) && hosting == company
	geo := bedrock && selector.InferenceGeo != "" || selector.Regions == nil && (selector.InferenceGeo == "global" || selector.InferenceGeo == "us" ||
		selector.InferenceGeo == "" && hosting == CompanyAnthropic ||
		(selector.InferenceGeo == "eu" || GoogleRegion(selector.InferenceGeo)) && providerID == string(ProviderGoogleCloud) && hosting == company)
	if !geo || selector.ChuteID != "" || selector.GPUCount != nil || selector.ReasoningMode != "" ||
		selector.DeploymentType != "" || selector.ModelFormat != "" || selector.ModelVersion != "" {
		return fmt.Errorf("deployment %s has an invalid %s upstream selector", deploymentID, providerID)
	}
	profile := bedrockProfilePattern.FindString(selector.Model)
	if bedrock {
		if err := validateBedrockRegions(deploymentID, strings.TrimSuffix(profile, "."), selector); err != nil {
			return err
		}
	}
	for routeID := range deployment.Routes {
		route := providerRoutes[routeID]
		if string(route.provider) != providerID || route.byAnthropic != (hosting == CompanyAnthropic) || claudeRoute(routeID) != claude ||
			route.mantle && profile != "" {
			return fmt.Errorf("deployment %s cannot use route %s", deploymentID, routeID)
		}
	}
	return nil
}

// validateBedrockRegions checks where a deployment on Amazon Bedrock runs. profile is the geography
// of the inference profile that it names, or empty where it names the model's own ID, which keeps
// each request in the Region that it goes to. A deployment lists the Regions that can call it, or
// none for the global profile, which every commercial Region can.
func validateBedrockRegions(deploymentID, profile string, selector compiledUpstream) error {
	geo, regions := selector.InferenceGeo, selector.Regions
	if profile != geo && (profile != "" || geo == "global") {
		return fmt.Errorf("deployment %s must name the %s inference profile of its model", deploymentID, geo)
	}
	valid := (regions == nil) == (geo == "global") && (!awsname.Region(geo) || slices.Equal(regions, []string{geo}))
	for index, region := range regions {
		valid = valid && awsname.Region(region) && !slices.Contains(regions[:index], region)
	}
	if !valid || regions != nil && len(regions) == 0 {
		return fmt.Errorf("deployment %s has an invalid list of Bedrock Regions", deploymentID)
	}
	return nil
}
