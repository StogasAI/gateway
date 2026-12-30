package catalog

import (
	"fmt"
	"maps"
	"slices"
)

func validateCompiledDeployments(graph compiledGraph, checks *valueChecks) error {
	names := make(namespace)
	for deploymentID, deployment := range graph.Deployments {
		if err := names.add("deployment", deploymentID, nil); err != nil {
			return err
		}
		if err := validateCompiledDeployment(graph, checks, deploymentID, deployment); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledDeployment(graph compiledGraph, checks *valueChecks, deploymentID string, deployment *compiledDeployment) error {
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
	providerID, err := validateDeploymentRoutes(graph, deploymentID, deployment)
	if err != nil {
		return err
	}
	// The gateway holds Stogas's own account only with Chutes.
	if deployment.StogasManaged && providerID != string(ProviderChutes) {
		return fmt.Errorf("deployment %s is served with Stogas's own %s account, which the gateway does not hold", deploymentID, providerID)
	}
	// Every customer on Stogas's own account shares its prompt cache. A deployment that is also
	// served with customers' own accounts would need the fact for each kind of credential.
	if deployment.StogasManaged && deployment.DataHandling.IsolatedPromptCache {
		return fmt.Errorf("deployment %s isolates the prompt cache of Stogas's own account, which every customer shares", deploymentID)
	}
	if err := validateDeploymentDataHandling("deployment "+deploymentID, deployment.DataHandling); err != nil {
		return err
	}
	if err := validateHIPAAExcludes("deployment "+deploymentID, deployment); err != nil {
		return err
	}
	if err := validateReachingOptions("deployment "+deploymentID, deployment, graph.Providers[providerID]); err != nil {
		return err
	}
	for _, routeID := range sortedRouteIDs(deployment) {
		route := deployment.Routes[routeID]
		owner := "deployment " + deploymentID + " route " + routeID
		// Stogas's own account runs no hosted tool. Without the client's cap a hold covers ten calls
		// and the provider gets no cap, so further calls could cost more than the customer's balance.
		// A tool there needs a cap that the gateway sends and a price for all that it adds.
		if len(route.HostedTools) > 0 && deployment.StogasManaged {
			return fmt.Errorf("%s offers hosted tools on Stogas's own account", owner)
		}
		// Nor does it run programs, because the model reads all that one returns (capture
		// openai/program-results).
		if route.Capabilities.ProgrammaticToolCalling && deployment.StogasManaged {
			return fmt.Errorf("%s runs programs on Stogas's own account", owner)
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
		if err := validateDeploymentPricing(owner, providerID, claudeRoute(routeID), route, checks); err != nil {
			return err
		}
		if err := validateHostedTools(owner, providerID, providerRoutes[routeID].tools(), route, deployment); err != nil {
			return err
		}
		if err := validateReasoningEfforts(owner, route.ReasoningEfforts); err != nil {
			return err
		}
	}
	// The provider's selector rules build on the route facts checked above.
	if err := validateDeploymentUpstreamSelector(deploymentID, providerID, graph.Providers[providerID].CompanyID, model, deployment); err != nil {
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
	return slices.DeleteFunc(slices.Clone(route.AcceptedInterfaces), func(name string) bool {
		accepted, _ := RouteForInterface(name)
		return providerRoutes[routeID].translates(accepted)
	})
}

func sortedRouteIDs(deployment *compiledDeployment) []string {
	return slices.Sorted(maps.Keys(deployment.Routes))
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
		if reasoningEffortIndex(alias) < 0 || slices.Contains(model.ReasoningEfforts, alias) ||
			!slices.Contains(model.ReasoningEfforts, effort) && (effort != "none" || model.Reasoning != "optional") {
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
			if !slices.Contains(model.ReasoningEfforts, effort) {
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
		if modelAuthorID != "anthropic" || budget.Minimum < 1 || budget.Maximum < budget.Minimum || budget.Maximum >= deployment.MaxOutputTokens {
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
