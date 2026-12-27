package catalog

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Tiers are provider neutral. Each deployment runs at exactly one.
const (
	TierStandard  = "standard"
	TierFlex      = "flex"
	TierFast      = "fast"
	TierUltrafast = "ultrafast"
)

var tierOrder = []string{TierStandard, TierFlex, TierFast, TierUltrafast}

// serviceTierNames maps the service_tier spellings that clients send and providers report to
// tiers. OpenAI renamed Priority to Fast and accepts both names.
var serviceTierNames = map[schemas.BifrostServiceTier]string{
	"default":   TierStandard,
	"standard":  TierStandard,
	"flex":      TierFlex,
	"fast":      TierFast,
	"priority":  TierFast,
	"ultrafast": TierUltrafast,
}

// providerServiceTiers maps each tier a provider offers to the service_tier value sent for it.
// Azure documents only the Priority name for Fast. Claude takes Fast as the speed field. Core
// sends auto as auto, which lets Anthropic run a Standard request on a Priority Tier commitment of
// the account, as its API does by default, and default as standard_only, which keeps Fast off it,
// as Anthropic names no Fast request that a commitment covers.
var providerServiceTiers = map[schemas.ModelProvider]map[string]schemas.BifrostServiceTier{
	schemas.OpenAI:    {TierStandard: "default", TierFlex: "flex", TierFast: "fast", TierUltrafast: "ultrafast"},
	schemas.Azure:     {TierStandard: "default", TierFlex: "flex", TierFast: "priority"},
	schemas.Anthropic: {TierStandard: "auto", TierFast: "default"},
	// The Gemini Developer API runs a request without a tier at Standard, whatever its project.
	ProviderGoogleAIStudio: {TierStandard: "", TierFlex: "flex", TierFast: "priority"},
}

// standardOnly serves providers, and Azure models other than OpenAI's and Claude, that take no
// service_tier.
var standardOnly = map[string]schemas.BifrostServiceTier{TierStandard: ""}

// claudeOutsideAnthropic sends no tier either. Claude on Google Cloud takes Fast as the speed
// field, which its adapter sets, whether Google or Anthropic runs it, and Azure sells Claude Fast as
// its own model, which runs every request at Fast and rejects speed.
var claudeOutsideAnthropic = map[string]schemas.BifrostServiceTier{TierStandard: "", TierFast: ""}

// geminiTiers sends no service_tier either: Gemini on Agent Platform takes Flex PayGo and Priority
// PayGo, which runs as Fast, in the header that GeminiTierHeader names.
var geminiTiers = map[string]schemas.BifrostServiceTier{TierStandard: "", TierFlex: "", TierFast: ""}

var geminiTierHeaderValues = map[string]string{TierFlex: "flex", TierFast: "priority"}

// bedrockOpenAITiers are the tiers of OpenAI's models on Bedrock. A request without a tier runs at
// Standard, and AWS offers these models neither Flex nor Priority.
var bedrockOpenAITiers = map[string]schemas.BifrostServiceTier{TierStandard: "", TierUltrafast: "ultrafast"}

// offeredTiers are the tiers that a deployment on the route can run at.
func offeredTiers(provider schemas.ModelProvider, modelFormat, routeID string) map[string]schemas.BifrostServiceTier {
	switch {
	case provider == schemas.Azure && modelFormat == "Anthropic" || provider == ProviderGoogleCloud && cloudRoutes[routeID].claude:
		return claudeOutsideAnthropic
	case schemas.ModelProvider(routeID) == CoreProviderGoogleCloudGenerateContent:
		return geminiTiers
	case coreProvider(provider, routeID) == CoreProviderAWSOpenAIResponses:
		return bedrockOpenAITiers
	}
	if tiers, ok := providerServiceTiers[provider]; ok && (provider != schemas.Azure || modelFormat == "OpenAI") {
		return tiers
	}
	return standardOnly
}

// GeminiTierHeader is the header and value that run a Gemini request on Agent Platform at its
// deployment's tier, or two empty strings at Standard. Without X-Vertex-AI-LLM-Request-Type: shared,
// a project's Provisioned Throughput serves the request first, as it serves a Standard one.
func GeminiTierHeader(deployment Deployment) (string, string) {
	if value := geminiTierHeaderValues[deployment.Upstream.ServiceTier]; value != "" &&
		schemas.ModelProvider(deployment.RouteID) == CoreProviderGoogleCloudGenerateContent {
		return "X-Vertex-AI-LLM-Shared-Request-Type", value
	}
	return "", ""
}

// servingTiers lists the tiers that a deployment can run a request at, best first, for the tier
// that the request names. Fast and Ultrafast are preferences, as providers treat them: OpenAI and
// Azure run a Fast request at Standard above its ramp rate. A route runs the request at the first
// of these tiers that it offers for the model, and each later one costs less. Standard and Flex
// are requirements: a request at Standard asks for neither Fast's price nor Flex's delays, and
// one at Flex asks for no higher price.
func servingTiers(tier string) []string {
	switch tier {
	case TierUltrafast:
		return []string{TierUltrafast, TierFast, TierStandard}
	case TierFast:
		return []string{TierFast, TierStandard}
	}
	return []string{tier}
}

// FallsBackToStandard reports whether a provider may run a request of the tier at Standard instead,
// which costs less: a tier that is a preference (servingTiers).
func FallsBackToStandard(tier string) bool {
	return tier == TierFast || tier == TierUltrafast
}

// requestedTier parses a client service_tier. An omitted value and auto leave the tier to the
// model selector.
func requestedTier(value *schemas.BifrostServiceTier) (string, error) {
	if value == nil || *value == schemas.BifrostServiceTierAuto {
		return "", nil
	}
	if tier, ok := serviceTierNames[*value]; ok {
		return tier, nil
	}
	return "", ErrUnsupportedServiceTier
}

// ReportedTier returns the tier that a provider response reports, or "" when it reports none.
// Claude reports Fast mode in speed wherever it can run at Fast: on Anthropic, on Azure and on
// Google Cloud. Its service_tier describes Priority Tier capacity instead.
// Gemini reports its tier in usageMetadata, in trafficType on Google Cloud and in serviceTier on
// Google AI Studio. Core turns both into service_tier, and reports provisioned for a request that a
// project's Provisioned Throughput served, which names no tier.
// OpenAI's models on Bedrock report service_tier as they do on OpenAI.
// Providers without tiers can report nothing that Stogas bills.
func ReportedTier(provider schemas.ModelProvider, deployment Deployment, serviceTier *schemas.BifrostServiceTier, speed *string) string {
	if provider == schemas.Anthropic || provider == schemas.Azure && deployment.Upstream.ModelFormat == "Anthropic" ||
		provider == ProviderGoogleCloud && cloudRoutes[deployment.RouteID].claude {
		serviceTier = (*schemas.BifrostServiceTier)(speed)
	} else if _, tiered := providerServiceTiers[provider]; !tiered && !deployment.runsGemini() && coreProvider(provider, deployment.RouteID) != CoreProviderAWSOpenAIResponses {
		return ""
	}
	if serviceTier == nil {
		return ""
	}
	return serviceTierNames[*serviceTier]
}

// ReservedCapacity reports whether a reply says that capacity which the account reserved ahead ran
// the call: a project's Provisioned Throughput for Gemini, which core reports as provisioned, or a
// Priority Tier commitment on Anthropic, which Claude reports as priority in usage.service_tier.
// OpenAI's Reserved Tier serves Standard and Fast requests too, and its replies do not say so.
func ReservedCapacity(provider schemas.ModelProvider, deployment Deployment, serviceTier *schemas.BifrostServiceTier) bool {
	switch {
	case serviceTier == nil:
		return false
	case deployment.runsGemini():
		return *serviceTier == schemas.BifrostServiceTierProvisioned
	case provider == schemas.Anthropic:
		return *serviceTier == schemas.BifrostServiceTierPriority
	}
	return false
}

func upstreamServiceTier(provider schemas.ModelProvider, deployment Deployment) *schemas.BifrostServiceTier {
	value := offeredTiers(provider, deployment.Upstream.ModelFormat, deployment.RouteID)[deployment.Upstream.ServiceTier]
	if value == "" {
		return nil
	}
	return &value
}

func tierRank(tier string) int {
	return slices.Index(tierOrder, tier)
}

// Reasoning modes select deployments as tiers do. A deployment's upstream.reasoningMode is empty
// in standard mode.
const (
	ModeStandard = "standard"
	ModePro      = "pro"
)

// variant is the service tier and reasoning mode that a request selects. An empty field leaves the
// choice to the selection: a named deployment's own tier and mode, and otherwise the Standard tier
// in standard mode.
type variant struct {
	tier string
	mode string
}

// upstreamMode is the upstream.reasoningMode of the deployments that a model selector, group or
// pool selects.
func (v variant) upstreamMode() string {
	if v.mode == ModePro {
		return ModePro
	}
	return ""
}

// tierField is the request field that selects the tier: speed on Messages, as Anthropic names it.
func tierField(route Route) string {
	if route == RouteMessages {
		return "speed"
	}
	return "service_tier"
}

// unavailable is the error for a request whose variant leaves no deployment. tiers returns the
// service tiers at which the key can use the model in a reasoning mode. The error says what the
// request can write in the field that decides, also when it left the field out: tierField, or
// reasoning.mode, which applies first.
func (v variant) unavailable(tierField string, tiers func(mode string) []string) error {
	other := ModePro
	if v.mode == ModePro {
		other = ModeStandard
	}
	if served := tiers(v.mode); len(served) > 0 {
		refusal := ErrServiceTierUnavailable
		refusal.Message = fmt.Sprintf(refusal.Message, tierField, policy.Enumerated(served, "or"))
		return refusal
	}
	if len(tiers(other)) > 0 {
		refusal := ErrReasoningModeUnavailable
		refusal.Message = fmt.Sprintf(refusal.Message, other)
		return refusal
	}
	return ErrModelUnavailable
}

// requestedMode parses a client reasoning.mode. An omitted value leaves the mode to the model
// selector.
func requestedMode(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return "", nil
	}
	var mode string
	if err := sonic.Unmarshal(raw, &mode); err != nil {
		return "", invalidField("reasoning.mode")
	}
	if mode != ModeStandard && mode != ModePro {
		return "", ErrUnsupportedReasoningMode
	}
	return mode, nil
}
