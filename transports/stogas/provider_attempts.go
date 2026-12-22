package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
)

// readUpstreamRecord reads what the provider said about the call of ctx, in its reply and in the
// head of its answer.
func readUpstreamRecord(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, response *schemas.BifrostResponse) billing.UpstreamRecord {
	if ctx == nil || resolution == nil {
		return billing.UpstreamRecord{}
	}
	head := providerHead(ctx)
	record := billing.UpstreamRecord{Status: head.Status}
	for _, name := range providerRequestIDHeaders(resolution.Provider) {
		if record.RequestID = head.Header(name); record.RequestID != "" {
			break
		}
	}
	switch resolution.Provider {
	case schemas.Azure:
		// Its header names the model with its version, where Azure reports it.
		if record.Model = head.Header("x-ms-served-model"); record.Model == "" && replyNamesModel(resolution) {
			record.Model = replyModel(response)
		}
	case catalog.ProviderChutes:
		// Chutes sends no request ID on encrypted calls; its records name the instance.
		record.Model = replyModel(response)
		record.Attestation = chutese2ee.InvocationInstance(ctx).Facts()
	default:
		record.Model = replyModel(response)
	}
	return record
}

// providerRequestIDHeaders are the response headers that name a call to its provider's support,
// most useful first. Azure sends apim-request-id, which its support asks for, with x-request-id.
// AWS names each call in x-amzn-requestid; Claude on AWS can also carry Anthropic's request-id.
func providerRequestIDHeaders(provider schemas.ModelProvider) []string {
	switch provider {
	case schemas.OpenAI:
		return []string{"x-request-id"}
	case schemas.Anthropic:
		return []string{"request-id"}
	case schemas.Azure:
		return []string{"apim-request-id", "x-request-id"}
	case catalog.ProviderAWS:
		return []string{"x-amzn-requestid", "request-id"}
	default:
		return []string{"x-request-id", "request-id"}
	}
}

// replyNamesModel says whether the model field of a pair's reply names the model that served. An
// Azure reply can repeat the deployment's name, which the customer chose, except Claude's, which is
// Anthropic's own reply and names the model whatever the deployment is called, without the header.
func replyNamesModel(resolution *catalog.ResolvedRequest) bool {
	return resolution.Provider != schemas.Azure || resolution.Deployment.Upstream.ModelFormat == "Anthropic"
}

// replyModel is the model that a reply names.
func replyModel(response *schemas.BifrostResponse) string {
	switch {
	case response == nil:
		return ""
	case response.ChatResponse != nil:
		return response.ChatResponse.Model
	case response.ResponsesResponse != nil:
		return response.ResponsesResponse.Model
	case response.ResponsesStreamResponse != nil && response.ResponsesStreamResponse.Response != nil:
		return response.ResponsesStreamResponse.Response.Model
	}
	return ""
}
