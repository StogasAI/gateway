package stogas

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/providers/azure"
	"github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// coreProvider is what the gateway uses of one of core's providers. The gateway calls them itself
// instead of through core's engine, which queues each call, retries it, falls back to other
// providers, picks among keys and rewrites bodies. The gateway decides all of that for each request
// from its policies and prices, so the engine would only have to be kept from doing it.
type coreProvider interface {
	ChatCompletion(*schemas.BifrostContext, schemas.Key, *schemas.BifrostChatRequest) (*schemas.BifrostChatResponse, *schemas.BifrostError)
	ChatCompletionStream(*schemas.BifrostContext, schemas.PostHookRunner, func(context.Context), schemas.Key, *schemas.BifrostChatRequest) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError)
	Responses(*schemas.BifrostContext, schemas.Key, *schemas.BifrostResponsesRequest) (*schemas.BifrostResponsesResponse, *schemas.BifrostError)
	ResponsesStream(*schemas.BifrostContext, schemas.PostHookRunner, func(context.Context), schemas.Key, *schemas.BifrostResponsesRequest) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError)
}

type provider struct {
	coreProvider
	// key is Stogas's own account, for a call whose pair brings none. Only Chutes has one.
	key schemas.Key
}

type providers map[schemas.ModelProvider]provider

// noBaseURL is the base URL of the providers on AWS and Google Cloud. Each of their calls names its
// own URL, so this one must not resolve: a call without its own never reaches Anthropic, OpenAI or
// Google with a cloud's credential.
const noBaseURL = "https://upstream-url-required.invalid"

// googleClientHeader names the caller of the Gemini Developer API to Google, which every gateway to it
// must do in the form company-product/version (https://aistudio.google.com/docs/partner-integration).
const googleClientHeader = "x-goog-api-client"

func googleClient() string { return "stogas-gateway/" + strings.TrimPrefix(GatewayVersion, "v") }

// googleTimeoutHeader names the seconds that Google gives a call of Gemini. Without it, the Gemini Developer
// API ends every call after 10 minutes, streams too, and Agent Platform one on Flex, where a call can wait
// for capacity that long (capture google-ai-studio/generate-content-server-timeout). googleTimeout is the
// most that Google documents (https://docs.cloud.google.com/gemini/platform/models/flex-paygo).
const (
	googleTimeoutHeader = "X-Server-Timeout"
	googleTimeout       = "1800"
)

// googleAIStudioBaseURL is the host of the Gemini Developer API. Requests take its v1beta version,
// which has every field and tool that Google documents, while v1 refuses labels.
func googleAIStudioBaseURL(config Config) string {
	return strings.TrimRight(defaultString(config.GoogleAIStudioBaseURL, "https://generativelanguage.googleapis.com"), "/")
}

// newProviders builds each provider that a route of the catalog names, on core's implementation of
// the API that the route speaks. AWS and Google Cloud have one for each API that they serve.
func newProviders(config Config, chutes *chutese2ee.Transport) (providers, error) {
	transport := &providerTransport{newProviderClients(nil, confidentialProduction(config), config.AllowPrivateProviderNetwork)}
	built := providers{}
	for _, route := range []struct {
		name, api schemas.ModelProvider
		baseURL   string
	}{
		{schemas.OpenAI, schemas.OpenAI, config.OpenAIBaseURL},
		{schemas.Anthropic, schemas.Anthropic, config.AnthropicBaseURL},
		// Azure's URL starts with the endpoint that each credential names.
		{schemas.Azure, schemas.Azure, ""},
		{catalog.ProviderGoogleAIStudio, schemas.Gemini, googleAIStudioBaseURL(config) + "/v1beta"},
		{catalog.ProviderAWS, schemas.Anthropic, noBaseURL},
		{catalog.CoreProviderAWSChatCompletions, schemas.OpenAI, noBaseURL},
		{catalog.CoreProviderAWSResponses, schemas.OpenAI, noBaseURL},
		{catalog.CoreProviderAWSOpenAIResponses, schemas.OpenAI, noBaseURL},
		{catalog.ProviderGoogleCloud, schemas.Anthropic, noBaseURL},
		{catalog.CoreProviderGoogleCloudGenerateContent, schemas.Gemini, noBaseURL},
		{catalog.CoreProviderGoogleCloudChatCompletions, schemas.OpenAI, noBaseURL},
		{catalog.CoreProviderGoogleCloudMetaResponses, schemas.OpenAI, noBaseURL},
		{catalog.CoreProviderGoogleCloudOpenAIResponses, schemas.OpenAI, noBaseURL},
	} {
		implementation, err := newCoreProvider(route.name, route.api, route.baseURL, transport)
		if err != nil {
			return nil, err
		}
		built[route.name] = provider{coreProvider: implementation}
	}
	if config.ChutesAPIKey == "" {
		return built, nil
	}
	baseURL := config.ChutesBaseURL
	if baseURL == "" {
		baseURL = defaultChutesBaseURL
	}
	implementation, err := newCoreProvider(catalog.ProviderChutes, schemas.OpenAI, baseURL, &chutesTransport{encrypted: chutes, standard: transport})
	if err != nil {
		return nil, err
	}
	built[catalog.ProviderChutes] = provider{implementation, schemas.Key{Value: literalSecret(config.ChutesAPIKey)}}
	return built, nil
}

// newCoreProvider builds core's implementation of api under the name that the catalog gives the
// provider, which sends its calls through transport.
func newCoreProvider(name, api schemas.ModelProvider, baseURL string, transport fasthttp.RoundTripper) (coreProvider, error) {
	logger := providerLibraryLogger{emit: writeOperationalLog}
	utils.SetLogger(logger)
	config := &schemas.ProviderConfig{
		NetworkConfig: schemas.DefaultNetworkConfig,
		// Core's providers fill their pools of replies with this many when they start.
		ConcurrencyAndBufferSize: schemas.ConcurrencyAndBufferSize{Concurrency: 1, BufferSize: 1},
	}
	config.NetworkConfig.BaseURL = baseURL
	config.NetworkConfig.DefaultRequestTimeoutInSeconds = int(billing.GatewayRequestLifetime.Seconds())
	config.NetworkConfig.Transport = transport
	config.NetworkConfig.BetaHeaderOverrides = claudeBetaOverrides
	if api == schemas.Gemini {
		config.NetworkConfig.ExtraHeaders = map[string]schemas.SecretVar{googleTimeoutHeader: literalSecret(googleTimeout)}
	}
	if name == catalog.ProviderGoogleAIStudio {
		config.NetworkConfig.ExtraHeaders[googleClientHeader] = literalSecret(googleClient())
	}
	if name != api {
		config.CustomProviderConfig = &schemas.CustomProviderConfig{CustomProviderKey: string(name), BaseProviderType: api}
	}
	switch api {
	case schemas.OpenAI:
		return openai.NewOpenAIProvider(config, logger), nil
	case schemas.Anthropic:
		return anthropic.NewAnthropicProvider(config, logger), nil
	case schemas.Gemini:
		return gemini.NewGeminiProvider(config, logger), nil
	case schemas.Azure:
		return azure.NewAzureProvider(config, logger)
	}
	return nil, fmt.Errorf("no provider implements %s", api)
}

// ProviderStream is a provider's stream from its first output on. Started holds the chunks up to and
// with that output, and Chunks brings the rest.
type ProviderStream struct {
	Started []*schemas.BifrostStreamChunk
	Chunks  chan *schemas.BifrostStreamChunk
}

// Call sends a request to its provider and returns the whole reply. ctx is the call's own.
func (p providers) Call(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (*schemas.BifrostResponse, *schemas.BifrostError) {
	call, failure := p.begin(ctx, request)
	if failure != nil {
		return nil, failure
	}
	response := &schemas.BifrostResponse{}
	if chat := request.ChatRequest; chat != nil {
		response.ChatResponse, failure = call.ChatCompletion(ctx, call.key, chat)
		response.ChatResponse.BackfillParams(chat)
	} else {
		response.ResponsesResponse, failure = call.Responses(ctx, call.key, request.ResponsesRequest)
		response.ResponsesResponse.BackfillParams(request.ResponsesRequest)
		utils.RestoreResponsesToolCalls(request.ResponsesRequest, response.ResponsesResponse)
	}
	if failure != nil {
		response = nil
		readFailure(ctx, failure)
	}
	call.finish(response, failure)
	return response, failure
}

// Stream sends a request to its provider and returns once the provider sent its first output, so
// that a call which fails before it can still be followed by another. A policy's output idle limit
// (utils.AttemptAbort) ends the wait for that output. ctx is the call's own.
func (p providers) Stream(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (ProviderStream, *schemas.BifrostError) {
	call, failure := p.begin(ctx, request)
	if failure != nil {
		return ProviderStream{}, failure
	}
	var chunks chan *schemas.BifrostStreamChunk
	if request.ChatRequest != nil {
		chunks, failure = call.ChatCompletionStream(ctx, readStreamFailure, nil, call.key, request.ChatRequest)
	} else {
		runner := utils.WrapResponsesToolRestorePostHookRunner(readStreamFailure, request.ResponsesRequest)
		chunks, failure = call.ResponsesStream(ctx, runner, nil, call.key, request.ResponsesRequest)
	}
	stream := ProviderStream{Chunks: chunks}
	if failure == nil {
		stream.Started, failure = startStream(ctx, chunks)
	} else {
		readFailure(ctx, failure)
	}
	if failure != nil {
		call.finish(nil, failure)
		return ProviderStream{}, failure
	}
	// The request's record ends the attempt with the stream, whose last event names its model.
	call.recordUpstream(nil)
	return stream, nil
}

// startStream reads a stream up to its first output. Core's own goroutine ends the stream when its
// context or its wait for that output does, so the read never outlives them.
func startStream(ctx *schemas.BifrostContext, chunks chan *schemas.BifrostStreamChunk) (started []*schemas.BifrostStreamChunk, failure *schemas.BifrostError) {
	output := false
	for chunk := range chunks {
		if failure = chunk.BifrostError; failure != nil {
			break
		}
		started = append(started, chunk)
		if output = !StreamStarting(chunk); output {
			break
		}
	}
	abort := utils.AttemptAbortFromContext(ctx)
	timedOut := !abort.Disarm()
	if failure == nil && !timedOut && (output || ctx.Err() == nil) {
		return started, nil
	}
	for range chunks {
		// Core's goroutine still sends what it read, and until it ends the usage can change.
	}
	switch {
	case timedOut:
		failure = outcome.Raise(ErrOutputTimeout)
		attachReportedUsage(ctx, failure)
	case failure == nil:
		failure = StoppedCallChunk(ctx).BifrostError
	}
	return nil, failure
}

// ErrOutputTimeout ends a call that sent no output within its policy's output idle limit.
var ErrOutputTimeout = outcome.New(outcome.Timeout).Saying("output_timeout", "The provider sent no output within the output idle limit.")

// providerCall is one call of a provider, which the request's record shows as an attempt.
type providerCall struct {
	coreProvider
	ctx     *schemas.BifrostContext
	key     schemas.Key
	state   *State
	attempt int
}

// begin signs a call in and starts its attempt. A call without a provider or a credential fails
// before an attempt, because no provider can get it.
func (p providers) begin(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (*providerCall, *schemas.BifrostError) {
	name, _, _ := request.GetRequestFields()
	provider, configured := p[name]
	account, own := providerAccountFrom(ctx)
	if !own {
		account.key = provider.key
	}
	if !configured || account.key.Value.GetValue() == "" {
		return nil, unsentFailure(outcome.ProviderUnavailable)
	}
	// Core keeps the body of a failure for readFailure, and of a success only for a call that asks for
	// it (keepRawReply).
	ctx.SetValue(schemas.BifrostContextKeyCaptureRawResponse, true)
	ctx.SetValue(schemas.BifrostContextKeyCaptureRawErrorsOnly, true)
	providerio.RecordStatus(ctx)
	state, _ := StateFrom(ctx)
	call := &providerCall{provider.coreProvider, ctx, account.key, state, state.beginProviderAttempt(time.Now())}
	if name == catalog.ProviderChutes {
		chutese2ee.SetRetryObserver(ctx, call.nextChutesInvocation)
	}
	if account.signIn != nil {
		sign, err := account.signIn(ctx)
		if err != nil {
			failure := signInFailure(err)
			call.finish(nil, failure)
			return nil, failure
		}
		ctx.SetValue(signedCallKey{}, signedCall{account.url, sign})
	}
	return call, nil
}

// nextChutesInvocation gives an invocation that a Chutes instance refused before it ran an attempt
// of its own. chutese2ee then invokes another instance within the same call.
func (c *providerCall) nextChutesInvocation(instanceID string, completedAt, startedAt time.Time) {
	c.state.setProviderAttemptUpstream(c.attempt, billing.UpstreamRecord{
		Status: providerio.Status(c.ctx), Attestation: chutese2ee.Instance{ID: instanceID}.Facts(),
	})
	c.state.finishProviderAttempt(c.attempt, completedAt, nil, outcome.Raise(outcome.New(outcome.ProviderUnavailable)))
	c.attempt = c.state.beginProviderAttempt(startedAt)
}

// finish records how a call ended.
func (c *providerCall) finish(response *schemas.BifrostResponse, failure *schemas.BifrostError) {
	c.state.finishProviderAttempt(c.attempt, time.Now(), response, failure)
	c.recordUpstream(response)
}

// recordUpstream records what the provider said about the call in its headers and reply.
func (c *providerCall) recordUpstream(response *schemas.BifrostResponse) {
	if c.state != nil {
		c.state.setProviderAttemptUpstream(c.attempt, readUpstreamRecord(c.ctx, c.state.Resolution, response))
	}
}

// providerHead is the head of the provider's answer to the call of ctx.
func providerHead(ctx *schemas.BifrostContext) outcome.Head {
	headers, _ := ctx.Value(schemas.BifrostContextKeyProviderResponseHeaders).(map[string]string)
	return outcome.Head{Status: providerio.Status(ctx), Headers: headers}
}

// ProviderHeader is a header of the provider's answer to the call of ctx, or empty.
func ProviderHeader(ctx *schemas.BifrostContext, name string) string {
	return providerHead(ctx).Header(name)
}

// ProviderAnswered reports whether the provider answered the call of ctx at all, with any status.
func ProviderAnswered(ctx *schemas.BifrostContext) bool { return providerio.Status(ctx) != 0 }

// readFailure reads a failure that core returned for the call of ctx, once, so that everything
// behind it sees one form (package outcome).
func readFailure(ctx *schemas.BifrostContext, failure *schemas.BifrostError) {
	outcome.Read(failure, providerHead(ctx))
	if chutese2ee.NotSent(ctx) {
		// Core can return before its transport does, which then says so only on the context.
		failure.Error.Error = &utils.NotSentError{Err: failure.Error.Error}
	}
	if state, _ := StateFrom(ctx); state != nil && state.Resolution != nil && state.Resolution.Provider == catalog.ProviderGoogleAIStudio {
		if failure.ExtraFields.BilledUsage == nil {
			return // Google AI Studio bills nothing of a stream that broke off (geminiReply.kept).
		}
		// It reports usage with the end of a reply that Gemini could not finish and bills none of it, only
		// what the events before had reported (geminiReply.billed).
		failure.ExtraFields.BilledUsage = nil
	}
	attachReportedUsage(ctx, failure)
}

// readStreamFailure is core's hook on each chunk of a stream.
func readStreamFailure(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, failure *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
	if failure != nil {
		readFailure(ctx, failure)
	}
	return response, failure
}

// attachReportedUsage has the failure of a call state the usage that its stream had reported. Core
// does so only where it ended the stream itself. Apart from Google AI Studio, no provider documents that
// a turn which broke off is free, none can tell a lost connection from a caller that left, and Stogas's
// own account pays what was charged either way.
func attachReportedUsage(call *schemas.BifrostContext, failure *schemas.BifrostError) {
	if failure == nil || failure.ExtraFields.BilledUsage != nil {
		return
	}
	usage, _ := call.Value(schemas.BifrostContextKeyStreamAccumulatedUsage).(*schemas.BifrostLLMUsage)
	if usage == nil || usage.PromptTokens == 0 && usage.CompletionTokens == 0 && usage.TotalTokens == 0 {
		return
	}
	reported := *usage
	failure.ExtraFields.BilledUsage = &reported
}

// unsentFailure is a call that never left the gateway, so no provider can have run it.
func unsentFailure(ended outcome.Outcome) *schemas.BifrostError {
	failure := outcome.Raise(outcome.New(ended))
	failure.Error.Error = &utils.NotSentError{Err: failure.Error.Error}
	return failure
}
