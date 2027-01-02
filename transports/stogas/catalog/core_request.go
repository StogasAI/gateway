package catalog

import (
	"encoding/json"
	"maps"
	"net/http"
	"strings"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
)

func (r *ResolvedRequest) ToBifrost(ctx *schemas.BifrostContext) (*schemas.BifrostRequest, error) {
	if r == nil {
		return nil, ErrUnsupportedRequest
	}
	if ctx != nil {
		r.NameModel(ctx)
	}
	switch {
	case r.Bridged() && r.wire == nil:
		// Translate has not run on a request that its deployment serves on the other interface.
		return nil, ErrUnsupportedRequest
	case r.chat != nil:
		body := r.readableChat(ctx, r.chat.ToBifrostChatRequest(ctx))
		if body == nil {
			return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This is not a valid Chat Completions request."}
		}
		body.Provider = r.CoreProvider()
		body.Model = r.Model
		body.Fallbacks = nil
		body.Params = new(*body.Params) // Not the typed request's own, which a second conversion reads.
		return &schemas.BifrostRequest{RequestType: r.WireRequestType(), ChatRequest: body}, nil
	case r.responses != nil:
		body := r.readableResponses(ctx, r.responses.ToBifrostResponsesRequest(ctx))
		if body == nil {
			return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This is not a valid Responses request."}
		}
		if ctx != nil {
			for key, value := range r.messagesContext {
				ctx.SetValue(key, value)
			}
			anthropicprovider.KeepNativeThinking(ctx, r.Deployment.NearestReasoningEffort)
		}
		body.Provider = r.CoreProvider()
		body.Model = r.Model
		body.Fallbacks = nil
		body.Params = new(*body.Params) // As for Chat Completions.
		body.Params.Reasoning, body.Params.Text = r.ownSettings.replace(body.Params.Reasoning, body.Params.Text)
		if tier := body.Params.ServiceTier; r.StandardOnly && tier != nil && *tier == schemas.BifrostServiceTierAuto {
			body.Params.ServiceTier = new(schemas.BifrostServiceTierDefault)
		}
		return &schemas.BifrostRequest{RequestType: r.WireRequestType(), ResponsesRequest: body}, nil
	default:
		return nil, ErrUnsupportedRequest
	}
}

// NameModel tells core which model the calls of ctx run, and whose it is. Core judges by both what a model
// takes, and a body can name a deployment instead, as Azure's does with the name that its owner chose.
func (r *ResolvedRequest) NameModel(ctx *schemas.BifrostContext) {
	name := r.Deployment.ModelID
	config := schemas.AliasConfig{ModelID: r.Model, ModelName: &name}
	if family, known := modelFamilies[r.Deployment.AuthorID]; known {
		config.ModelFamily = &family
	}
	ctx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{Key: r.Model, Config: &config})
}

// modelFamilies are core's words for the authors whose models get a form of their own, by the author's ID.
// Core tells the family of any other model by its name.
var modelFamilies = map[string]schemas.ModelFamily{
	"anthropic":  schemas.ModelFamilyAnthropic,
	"mistral-ai": schemas.ModelFamilyMistral,
	"openai":     schemas.ModelFamilyOpenAI,
}

// SetWireModel binds the already authorized catalog deployment to the exact
// customer deployment name used on the provider request. It does not change
// the catalog deployment, pricing, receipt identity or the model that the
// provider must report.
func (r *ResolvedRequest) SetWireModel(model string) error {
	if r == nil {
		return ErrUnsupportedRequest
	}
	model = strings.TrimSpace(model)
	if model == "" || len(model) > 256 || strings.ContainsAny(model, "\x00\r\n") {
		return ErrModelUnavailable
	}
	if r.reportedModel == "" {
		r.reportedModel = r.Model
	}
	r.Model = model
	return nil
}

// ReportedModel is the model that the provider must report serving: the catalog's upstream
// model, also once the wire names a customer's deployment. Agent Platform reports Meta's models
// under their publisher, as meta/muse-spark-1.3 (capture google-cloud/responses-reasoning).
func (r *ResolvedRequest) ReportedModel() string {
	if r == nil {
		return ""
	}
	if r.reportedModel != "" {
		return r.reportedModel
	}
	if r.RunsMetaModel() {
		return "meta/" + r.Model
	}
	return r.Model
}

// BareModel is a model's name, as we send it or as a reply reports it, without the prefixes that a
// provider's APIs repeat in some replies and leave out of others. No reply of OpenAI's models on Agent
// Platform has been recorded, so theirs may arrive as gpt-6.3-astra or as openai/gpt-6.3-astra. On
// Bedrock, Chat Completions repeats the geography of the inference profile, while the Messages API
// leaves it out, as anthropic.claude-haiku-4-5-20251001-v1:0 for
// us.anthropic.claude-haiku-4-5-20251001-v1:0 (capture aws/automatic-prompt-caching), and at
// bedrock-mantle the publisher too, as claude-opus-5-5 for anthropic.claude-opus-5-5. Other gateways
// saw OpenAI's GPT models there as openai.gpt-5.5, and as global.openai.gpt-6-astra through a profile,
// and theirs may leave the publisher out as Claude's do.
func (r *ResolvedRequest) BareModel(name string) string {
	switch {
	case r.Deployment.Hosting == CompanyAmazon:
		publisher := "anthropic."
		if r.runsOpenAIOnBedrock() {
			publisher = "openai."
		}
		return strings.TrimPrefix(strings.TrimPrefix(name, r.Deployment.Upstream.InferenceGeo+"."), publisher)
	case r.RunsOpenAIOnCloud():
		return strings.TrimPrefix(name, "openai/")
	}
	return name
}

// SanitizeClientMetadata keeps the client's metadata from the provider, which reads it only to
// label what it stores, so a request that stores keeps it.
func (r *ResolvedRequest) SanitizeClientMetadata() {
	if r == nil || r.providerState.Store {
		return
	}
	if r.chat != nil {
		r.chat.ChatParameters.Metadata = nil
	}
	if r.responses != nil {
		r.responses.ResponsesParameters.Metadata = nil
	}
}

func (r *ResolvedRequest) RequireUpstreamUsage() {
	if r == nil || r.chat == nil || !r.chat.IsStreamingRequested() {
		return
	}
	if r.chat.ChatParameters.StreamOptions == nil {
		r.chat.ChatParameters.StreamOptions = &schemas.ChatStreamOptions{}
	}
	r.chat.ChatParameters.StreamOptions.IncludeUsage = new(true)
}

func (r *ResolvedRequest) ApplyProviderSamplingParameters() {
	if r == nil {
		return
	}
	if topK, ok := rawIntValue(r.pricing.RawBody["top_k"]); ok {
		if r.chat != nil {
			r.chat.ChatParameters.TopK = &topK
		} else if r.responses != nil {
			r.SetExtraParam("top_k", topK)
		}
	}
	if stopSequences, ok := rawStringListValue(r.pricing.RawBody["stop_sequences"]); ok && r.responses != nil {
		r.SetExtraParam("stop", stopSequences)
	}
}

func (r *ResolvedRequest) SetSpeed(speed string) {
	if r == nil {
		return
	}
	normalized := strings.ToLower(strings.TrimSpace(speed))
	if r.chat != nil {
		if normalized == "fast" {
			r.chat.ChatParameters.Speed = &normalized
		} else {
			r.chat.ChatParameters.Speed = nil
		}
	}
	if r.responses != nil {
		params := copyStringAnyMap(r.responses.ExtraParams)
		if normalized == "fast" {
			params["speed"] = normalized
		} else {
			delete(params, "speed")
		}
		r.responses.SetExtraParams(params)
	}
}

func (r *ResolvedRequest) SetExtraParam(name string, value any) {
	if r == nil {
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if r.chat != nil {
		params := copyStringAnyMap(r.chat.ExtraParams)
		params[name] = value
		r.chat.SetExtraParams(params)
		return
	}
	if r.responses != nil {
		params := copyStringAnyMap(r.responses.ExtraParams)
		params[name] = value
		r.responses.SetExtraParams(params)
	}
}

type requestWithSettableExtraParams interface {
	SetExtraParams(params map[string]any)
}

func filterRequestExtraParams(rawData map[string]json.RawMessage, provider schemas.ModelProvider, route Route) (map[string]any, error) {
	typedFields := typedOpenAIRequestFields(provider, route)
	if len(typedFields) == 0 {
		return nil, ErrCatalogUnavailable
	}
	// Typed request decoding ignores unknown OpenAI-compatible extension fields.
	// Keep that compatibility at the public boundary, but forward only the small
	// provider-specific allowlist below. A client extension must never become an
	// upstream parameter merely because Bifrost learns it later.
	extraParams := extractExtraParams(rawData, typedFields)
	return FilterExtraParams(provider, route, extraParams), nil
}

func extractExtraParams(rawData map[string]json.RawMessage, knownFields map[string]bool) map[string]any {
	extraParams := make(map[string]any)
	for key, value := range rawData {
		if knownFields[key] {
			continue
		}
		// The context of a review is Claude Code's own, which Anthropic gets as it was written.
		if key == "safeguards" {
			extraParams[key] = value
			continue
		}
		var decoded any
		if err := sonic.Unmarshal(value, &decoded); err != nil {
			continue
		}
		extraParams[key] = decoded
	}
	return extraParams
}

func typedOpenAIRequestFields(provider schemas.ModelProvider, route Route) map[string]bool {
	fields := KnownFields(route)
	if allowedClientExtraParams(provider, route)["repetition_penalty"] {
		fields = maps.Clone(fields)
		delete(fields, "repetition_penalty")
	}
	if route != RouteResponses {
		return fields
	}
	fields = maps.Clone(fields)
	delete(fields, "cache_control")
	delete(fields, "context_management")
	delete(fields, "reasoning.effort")
	delete(fields, "task_budget")
	return fields
}

func copyStringAnyMap(values map[string]any) map[string]any {
	out := make(map[string]any, len(values))
	maps.Copy(out, values)
	return out
}
