package stogashttp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

type stogasContextKey string

const (
	stogasMetadataKey   stogasContextKey = "stogas.metadata"
	stogasProofSaltsKey stogasContextKey = "stogas.proof-salts"

	stogasHeaderMetadata = "Stogas-Metadata"
	stogasHeaderProofKey = "Stogas-Proof-Key"
)

func inferenceRequestID(ctx *requestContext) (string, error) {
	if ctx.requestID != "" {
		return ctx.requestID, nil
	}
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	value := id.String()
	ctx.requestID = value
	ctx.writer.Header().Set("X-Request-ID", value)
	if isMessagesRequest(ctx.request) {
		// Anthropic's SDKs read a request's ID from request-id.
		ctx.writer.Header().Set("Request-Id", value)
	}
	return value, nil
}

func newRequestContext(ctx *requestContext, startedAt time.Time, resolution *catalog.ResolvedRequest, credential apiCredential, nodeID string) (*schemas.BifrostContext, *stogas.State, context.CancelFunc, error) {
	// Every pair has the first pair's total: credential policies, and rules
	// whose condition reads the candidate, cannot set it. The first of the
	// models that a request lists sets it for all.
	total := resolution.RequestTimeouts().Total()
	responseDeadline := startedAt.Add(total)
	if !time.Now().Before(responseDeadline) {
		return nil, nil, nil, context.DeadlineExceeded
	}
	bifrostCtx := schemas.NewBifrostContext(
		providerio.WithBudget(context.Background(), ctx.memory),
		startedAt.Add(billing.GatewayRequestLifetime),
	)
	cancel := bifrostCtx.Cancel
	ctx.deliveryDeadline = responseDeadline.Add(downstreamWriteIdleTimeout)
	ctx.unpadded, ctx.pacing = !resolution.PadsReply(), resolution.Pacing()
	requestID, err := inferenceRequestID(ctx)
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("generate request ID: %w", err)
	}
	bifrostCtx.SetValue(schemas.BifrostContextKeyRequestID, requestID)
	bifrostCtx.SetValue(schemas.BifrostContextKeyIntegrationType, "openai")
	bifrostCtx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	// Core's idle timer ends provider reads. The caller's idle limit ends only
	// delivery, so a silent provider stream may last the request lifetime.
	bifrostCtx.SetValue(schemas.BifrostContextKeyStreamIdleTimeout, billing.GatewayRequestLifetime)
	state := stogas.NewState(resolution, credential.Raw)
	state.Token = credential.Token
	state.NodeID = strings.ToLower(strings.TrimSpace(nodeID))
	state.RequestID = requestID
	state.SessionID, err = stogas.RequestSessionID(resolution.RawBody(), ctx.request.Header)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	state.Agent, err = stogas.RequestAgent(ctx.request.Header, state.SessionID)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	state.Trace = stogas.RequestTrace(ctx.request.Header)
	state.MetadataHeader = ctx.request.Header.Values(stogas.MetadataHeader)
	state.App = stogas.RequestApp(ctx.request.Header)
	state.UserAgent = stogas.RequestUserAgent(ctx.request.Header)
	state.RequestedModels = ctx.requestedModels
	state.EncryptionKeyIDs = ctx.encryptionKeyIDs
	state.MissingEncryptionKeyIDs = ctx.missingEncryptionKeyIDs
	state.Transport = ctx.transport()
	state.KeyExchange = ctx.keyExchange()
	state.ReportOnlyRules = resolution.ReportOnlyRules()
	state.StartedAt = startedAt
	state.RequestLifetime = billing.GatewayRequestLifetime
	state.Uncounted = ctx.classifies != nil
	if ctx.memory != nil {
		state.KeepMemory = ctx.memory.keep
	}
	stogas.SetState(bifrostCtx, state)

	metadata, err := metadataHeader(ctx)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if metadata {
		bifrostCtx.SetValue(stogasMetadataKey, true)
	}
	salts, err := proofKeyHeader(ctx, requestID)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if salts != nil {
		bifrostCtx.SetValue(stogasProofSaltsKey, salts)
	}

	wait := newResponseDeadline(startedAt, total)
	ctx.responseWait = wait
	client := ctx.request.Context()
	observed := make(chan struct{})
	stopObserver := context.AfterFunc(client, func() {
		state.MarkClientStopped()
		close(observed)
	})
	stopObservation := func() {
		if stopObserver() {
			// Stopping owns completion only if the callback cannot run. An
			// already observed disconnect still belongs in final accounting.
			if client.Err() != nil {
				state.MarkClientStopped()
			}
			close(observed)
		}
		// AfterFunc's stop alone does not wait for an in-progress callback.
		<-observed
	}
	ctx.stopClientObservation = stopObservation
	return bifrostCtx, state, func() {
		stopObservation()
		wait.stop()
		cancel()
	}, nil
}

func (ctx *requestContext) finishClientWait() {
	ctx.responseWait.stop()
	if ctx.stopClientObservation != nil {
		ctx.stopClientObservation()
	}
}

func (ctx *requestContext) inferenceWaitError() error {
	if ctx.responseWait.timedOut() {
		return context.DeadlineExceeded
	}
	return ctx.request.Context().Err()
}

func metadataHeader(ctx *requestContext) (bool, error) {
	values := ctx.request.Header.Values(stogasHeaderMetadata)
	if len(values) > 1 {
		return false, fmt.Errorf("Send the %s header only once.", stogasHeaderMetadata)
	}
	raw := ""
	if len(values) == 1 {
		raw = strings.TrimSpace(string(values[0]))
	}
	if raw == "" {
		return false, nil
	}
	switch raw {
	case "v1":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be v1.", stogasHeaderMetadata)
	}
}

func wantsMetadata(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	value, _ := ctx.Value(stogasMetadataKey).(bool)
	return value
}

// proofKeyHeader derives the request's salts from the client's proof key, so that the
// commitments in the request's record prove its content to the key's holder without a
// receipt. The key goes no further than this call, and its header leaves the request.
func proofKeyHeader(ctx *requestContext, requestID string) (*[2][32]byte, error) {
	values := ctx.request.Header.Values(stogasHeaderProofKey)
	if len(values) == 0 {
		return nil, nil
	}
	ctx.request.Header.Del(stogasHeaderProofKey)
	refused := fmt.Errorf("%s must be one 32-byte key in base64url without padding.", stogasHeaderProofKey)
	if len(values) > 1 {
		return nil, refused
	}
	salts, err := verifier.ProofSalts(values[0], requestID)
	if errors.Is(err, verifier.ErrProofKey) {
		return nil, refused
	}
	if err != nil {
		return nil, err
	}
	return &salts, nil
}

// proofSalts are the salts that the request's proof key gives it, or nil without one.
func proofSalts(ctx *schemas.BifrostContext) *[2][32]byte {
	if ctx == nil {
		return nil
	}
	salts, _ := ctx.Value(stogasProofSaltsKey).(*[2][32]byte)
	return salts
}

// wantsCommitments reports whether the request's record commits its content: for its
// receipt, or for the holder of its proof key.
func wantsCommitments(ctx *schemas.BifrostContext) bool {
	return wantsMetadata(ctx) || proofSalts(ctx) != nil
}
