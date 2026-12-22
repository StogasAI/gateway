package chutese2ee

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/valyala/fasthttp"
)

type Options struct {
	APIKey     string
	APIBaseURL string
	// NVIDIAServiceKey is NVIDIA's attestation service key, or "" to send GPU evidence without one.
	NVIDIAServiceKey        string
	RequireProductionOrigin bool
	// RequirePostQuantumTLS is set for a confidential gateway outside local development. Its
	// connections to Chutes' API then require a post-quantum hybrid key exchange, and each
	// invocation requires what the catalog states for its route (providerio.SetKeyExchange).
	RequirePostQuantumTLS bool
	RequestTimeout        time.Duration
}

type invocationMetadataKey struct{}
type invocationKey struct{}
type retryObserverKey struct{}
type usageObserverKey struct{}
type dispatchKey struct{}

type invocation struct {
	target       ModelTarget
	attempts     int
	retryAllowed func() bool
}

// SetInvocation passes a provider call into the private transport: the chute
// that the request was routed to, and the remaining request allowance. The
// caller wait may forbid another attempt without interrupting an invocation
// already in flight. Install it before provider dispatch; a call without it is
// not sent.
func SetInvocation(ctx interface{ SetValue(any, any) }, target ModelTarget, attempts int, retryAllowed func() bool) {
	ctx.SetValue(invocationKey{}, invocation{target, max(1, attempts), retryAllowed})
}

// SetRetryObserver reports an invocation that its instance refused before it ran, only when another
// one is about to start. Failed ticket preparation is not a new dispatch.
func SetRetryObserver(ctx interface{ SetValue(any, any) }, observe func(instanceID string, completedAt, nextStartedAt time.Time)) {
	ctx.SetValue(retryObserverKey{}, observe)
}

// SetUsageObserver reports, once, that the stream of the call carries the usage so far with its
// output. Chutes instances add that usage to every chunk of an encrypted stream.
func SetUsageObserver(ctx interface{ SetValue(any, any) }, observe func()) {
	ctx.SetValue(usageObserverKey{}, observe)
}

// NotSent reports that the transport failed this request before it sent any
// invocation, so the provider received nothing it could bill. An earlier
// dispatch on the same context keeps it false.
func NotSent(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	dispatched, ok := ctx.Value(dispatchKey{}).(bool)
	return ok && !dispatched
}

func recordDispatch(ctx context.Context, dispatched bool) {
	setter, ok := ctx.(interface{ SetValue(any, any) })
	if !ok || !dispatched && ctx.Value(dispatchKey{}) != nil {
		return
	}
	setter.SetValue(dispatchKey{}, dispatched)
}

// Instance is what the request record says about the instance that the latest invocation went
// to: its ID, the SHA-256 of its key, which the instance's attestation covers and which the
// invocation was encrypted to, and the SHA-256 of the registers of the measurement in Chutes's
// list that its quote matched. Chutes sends no request ID on encrypted calls, so its records find
// a call by instance and time.
type Instance struct {
	ID                  string
	EncryptionKeySHA256 string
	MeasurementSHA256   string
}

// Facts names what the record's provider_attestation holds for a call to the instance. An
// instance that turned a call away before the call was encrypted to it has only its ID.
func (i Instance) Facts() map[string]string {
	facts := map[string]string{}
	for name, value := range map[string]string{
		"instance_id": i.ID, "encryption_key_sha256": i.EncryptionKeySHA256, "measurement_sha256": i.MeasurementSHA256,
	} {
		if value != "" {
			facts[name] = value
		}
	}
	if len(facts) == 0 {
		return nil
	}
	return facts
}

// InvocationInstance returns the instance of the latest invocation. The transport publishes it
// before dispatch; tickets and keys stay private.
func InvocationInstance(ctx context.Context) Instance {
	if ctx == nil {
		return Instance{}
	}
	instance, _ := ctx.Value(invocationMetadataKey{}).(Instance)
	return instance
}

func setInvocationMetadata(ctx context.Context, ticket *reservedTicket) {
	setter, ok := ctx.(interface{ SetValue(any, any) })
	if !ok {
		return
	}
	var instance Instance
	if ticket != nil {
		key, err := base64.StdEncoding.DecodeString(ticket.PublicKey)
		if err != nil {
			return
		}
		digest := sha256.Sum256(key)
		instance = Instance{ID: ticket.InstanceID, EncryptionKeySHA256: hex.EncodeToString(digest[:]), MeasurementSHA256: ticket.MeasurementSHA256}
	}
	setter.SetValue(invocationMetadataKey{}, instance)
}

type Transport struct {
	api                   *apiClient
	unaryClients          providerio.Clients
	streamClients         providerio.Clients
	diagnostics           *diagnostics
	attestor              *attestor
	pools                 *poolState
	managedCredential     *credentialState
	managedFingerprint    credentialFingerprint
	credentialsMu         sync.Mutex
	credentials           map[credentialFingerprint]*credentialState
	credentialWG          sync.WaitGroup
	credentialCleanupStop chan struct{}
	credentialCleanupDone chan struct{}
	closed                atomic.Bool
}

func New(options Options) (*Transport, error) {
	if options.RequestTimeout <= 0 {
		return nil, errors.New("missing Chutes request timeout")
	}
	api, err := newAPIClient(
		options.APIKey,
		options.APIBaseURL,
		options.RequireProductionOrigin,
		options.RequirePostQuantumTLS,
	)
	if err != nil {
		return nil, err
	}
	diagnostics := &diagnostics{}
	attestor, err := newAttestor(api, diagnostics, options.NVIDIAServiceKey)
	if err != nil {
		api.close()
		return nil, err
	}
	transport := &Transport{
		api:         api,
		diagnostics: diagnostics,
		attestor:    attestor,
	}
	transport.pools = newPoolState(api, attestor, diagnostics)
	transport.pools.managed = true
	transport.managedCredential = &credentialState{
		api:         api,
		pools:       transport.pools,
		diagnostics: diagnostics,
		lastUsed:    time.Now(),
	}
	transport.managedFingerprint = fingerprintCredential(api.apiKey)
	transport.credentials = make(map[credentialFingerprint]*credentialState)
	transport.unaryClients = newInvokeClients(options.RequirePostQuantumTLS, false, options.RequestTimeout)
	transport.streamClients = newInvokeClients(options.RequirePostQuantumTLS, true, options.RequestTimeout)
	transport.credentialCleanupStop = make(chan struct{})
	transport.credentialCleanupDone = make(chan struct{})
	go transport.cleanupCredentials()
	return transport, nil
}

// newInvokeClients builds the clients that send invocations. A confidential gateway has one for
// each key exchange rule that a route can state, and another gateway has one client for both.
func newInvokeClients(confidential, streaming bool, requestTimeout time.Duration) providerio.Clients {
	if !confidential {
		client := newInvokeClient(&tls.Config{MinVersion: tls.VersionTLS13}, streaming, requestTimeout)
		return providerio.Clients{PostQuantum: client, HybridOrP384: client}
	}
	return providerio.Clients{
		PostQuantum:  newInvokeClient(keyexchange.RequirePostQuantum(nil), streaming, requestTimeout),
		HybridOrP384: newInvokeClient(keyexchange.RequireHybridOrP384(nil), streaming, requestTimeout),
	}
}

func newInvokeClient(tlsConfig *tls.Config, streaming bool, requestTimeout time.Duration) *fasthttp.Client {
	client := &fasthttp.Client{
		TLSConfig:                 tlsConfig,
		MaxConnsPerHost:           5000,
		MaxIdleConnDuration:       30 * time.Second,
		MaxConnDuration:           5 * time.Minute,
		MaxConnWaitTimeout:        30 * time.Second,
		ReadTimeout:               requestTimeout,
		WriteTimeout:              5 * time.Minute,
		MaxResponseBodySize:       maxDecryptedResponse + (2 << 20),
		MaxIdemponentCallAttempts: 1,
		NoDefaultUserAgentHeader:  true,
		StreamResponseBody:        streaming,
		Transport:                 providerio.NewTransport(maxDecryptedResponse+(2<<20), true),
		ConnPoolStrategy:          fasthttp.FIFO,
		RetryIfErr: func(_ *fasthttp.Request, _ int, _ error) (bool, bool) {
			return false, false
		},
	}
	if streaming {
		client.MaxConnDuration = 0
	}
	return client
}

func (t *Transport) Close() {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return
	}
	if t.credentialCleanupStop != nil {
		close(t.credentialCleanupStop)
		<-t.credentialCleanupDone
	}
	t.credentialsMu.Lock()
	dynamicCredentials := make([]*credentialState, 0, len(t.credentials))
	for _, credential := range t.credentials {
		dynamicCredentials = append(dynamicCredentials, credential)
	}
	t.credentials = nil
	t.credentialsMu.Unlock()
	t.credentialWG.Wait()
	closeCredentialStates(dynamicCredentials)
	if t.pools != nil {
		t.pools.close()
	}
	if t.attestor != nil {
		t.attestor.close()
	}
	if t.api != nil {
		t.api.close()
	}
	t.unaryClients.CloseIdleConnections()
	t.streamClients.CloseIdleConnections()
}

func (t *Transport) Diagnostics() DiagnosticsSnapshot {
	if t == nil || t.pools == nil || t.diagnostics == nil {
		return DiagnosticsSnapshot{Chutes: []ChuteDiagnostic{}}
	}
	t.credentialsMu.Lock()
	poolStates := make([]*poolState, 0, len(t.credentials)+1)
	poolStates = append(poolStates, t.pools)
	activeCredentialPools := 0
	if t.managedCredential != nil && t.managedCredential.active > 0 {
		activeCredentialPools++
	}
	for _, credential := range t.credentials {
		poolStates = append(poolStates, credential.pools)
		if credential.active > 0 {
			activeCredentialPools++
		}
	}
	credentialPools := len(poolStates)
	byokCredentialPools := len(t.credentials)
	t.credentialsMu.Unlock()

	health := aggregatePoolHealth(poolStates)
	t.attestor.addVerificationHealth(health, time.Now())
	snapshot := t.diagnostics.snapshot(health)
	snapshot.CredentialPools = credentialPools
	snapshot.ActiveCredentialPools = activeCredentialPools
	snapshot.BYOKCredentialPools = byokCredentialPools
	snapshot.CredentialCapacity = maximumCredentialPools
	snapshot.CredentialHits = t.diagnostics.credentialHits.Load()
	snapshot.CredentialMisses = t.diagnostics.credentialMisses.Load()
	snapshot.CredentialExpired = t.diagnostics.credentialExpired.Load()
	snapshot.CredentialEvicted = t.diagnostics.credentialEvicted.Load()
	snapshot.CredentialRejected = t.diagnostics.credentialRejected.Load()
	snapshot.PoolTargets = t.diagnostics.poolTargets.Load()
	snapshot.PoolTargetCapacity = maximumPoolTargets
	snapshot.TargetRejections = t.diagnostics.targetRejections.Load()
	snapshot.EvidenceInFlight = t.diagnostics.evidenceInFlight.Load()
	snapshot.EvidenceCapacity = maximumConcurrentEvidenceRefreshes
	snapshot.EvidenceRejected = t.diagnostics.evidenceRejected.Load()
	snapshot.NVIDIA = t.diagnostics.nvidia.snapshot()
	snapshot.NVIDIAKeys = t.diagnostics.nvidiaKeys.snapshot()
	snapshot.IntelCollateral = t.diagnostics.intelCollateral.snapshot()
	snapshot.MeasurementList = t.diagnostics.measurementList.snapshot()
	snapshot.ImageDigestList = t.diagnostics.imageDigestList.snapshot()
	if t.attestor != nil {
		snapshot.MeasurementListAgeSeconds = int64(t.attestor.policies.age(time.Now()).Seconds())
		snapshot.Measurements, snapshot.SkippedMeasurements = t.attestor.policies.counts()
		snapshot.NVIDIAServiceKeyRefused = t.attestor.gpus.ServiceKeyRefused()
		snapshot.IntelCollateralStale = t.attestor.tdx.CollateralStale()
		snapshot.NVIDIAKeysStale = t.attestor.gpus.KeysStale()
	}
	return snapshot
}

// Why a call failed before an instance could run it, as its client reads it.
var (
	errNoInstance    = outcome.New(outcome.ProviderUnavailable)
	errConfiguration = outcome.New(outcome.ProviderUnavailable).Saying("upstream_configuration_error", "Our provider configuration is unavailable.")
	errVerification  = outcome.New(outcome.ProviderUnavailable).Saying("upstream_verification_failed", "The provider did not pass verification, so the gateway did not send the request.")
)

// RoundTrip sends the call that request's context describes (SetInvocation). The wait for an
// instance and the sockets below share that context's deadline.
func (t *Transport) RoundTrip(_ *fasthttp.HostClient, request *fasthttp.Request, response *fasthttp.Response) (bool, error) {
	ctx := utils.RequestContext(request)
	dispatched := false
	defer func() {
		if !dispatched {
			recordDispatch(ctx, false)
		}
	}()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	call, _ := ctx.Value(invocationKey{}).(invocation)
	originalPath := string(request.URI().Path())
	if t == nil || t.closed.Load() || !validModelTarget(call.target) ||
		originalPath != "/v1/chat/completions" || string(request.Header.Method()) != http.MethodPost {
		return false, errConfiguration
	}
	payload := append([]byte(nil), request.Body()...)
	defer clear(payload)
	var metadata struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := json.Unmarshal(payload, &metadata); err != nil || strings.TrimSpace(metadata.Model) == "" {
		return false, errConfiguration
	}
	chuteID := call.target.ChuteID
	apiKey, err := chutesAPIKeyFromAuthorization(string(request.Header.Peek("Authorization")))
	if err != nil {
		return false, errConfiguration
	}
	credential, releaseCredential, err := t.acquireCredential(apiKey)
	if errors.Is(err, errCredentialCapacity) {
		return false, errNoInstance.After(time.Second)
	}
	if err != nil {
		return false, errConfiguration
	}
	defer func() {
		if releaseCredential != nil {
			releaseCredential()
		}
	}()
	credential.diagnostics.registerModel(chuteID, metadata.Model)
	observeRetry, _ := ctx.Value(retryObserverKey{}).(func(string, time.Time, time.Time))
	mayRetry := func() bool { return call.retryAllowed == nil || call.retryAllowed() }
	// refused is the failure of the last invocation, whose instance did not run it.
	var refused error
	var refusedAt time.Time
	var refusedBy string
	setInvocationMetadata(ctx, nil)
	for attempt := 0; attempt < call.attempts && (attempt == 0 || mayRetry()); attempt++ {
		ticket, err := credential.pools.reserve(ctx, call.target)
		if err != nil {
			if ended := ctx.Err(); ended != nil {
				return false, ended
			}
			return false, ticketFailure(err, credential == t.managedCredential)
		}
		encrypted, err := encryptRequest(ticket.PublicKey, payload)
		if err != nil {
			credential.diagnostics.recordProtocolFailure(chuteID)
			return false, ErrInvalidE2EEResponse
		}
		if err := ctx.Err(); err != nil {
			clear(encrypted.Body)
			return false, err
		}
		if refused != nil {
			if !mayRetry() {
				clear(encrypted.Body)
				break
			}
			if observeRetry != nil {
				observeRetry(refusedBy, refusedAt, time.Now())
			}
			response.Reset()
		}
		configureInvokeRequest(request, credential, ticket, encrypted.Body, metadata.Stream, originalPath)
		setInvocationMetadata(ctx, &ticket)
		dispatched = true
		recordDispatch(ctx, true)
		streaming := false
		if metadata.Stream {
			streaming, err = t.roundTripStream(ctx, credential, request, response, ticket, encrypted, releaseCredential)
		} else {
			err = t.roundTripUnary(ctx, credential, request, response, ticket, encrypted)
		}
		clear(encrypted.Body)
		if streaming {
			releaseCredential = nil // The stream holds it until its end.
		}
		if err != nil || streaming || !refusedByInstance(response) {
			return false, err
		}
		refused = errNoInstance.After(parseRetryAfter(string(response.Header.Peek("Retry-After")), time.Now()))
		refusedAt, refusedBy = time.Now(), ticket.InstanceID
	}
	return false, refused
}

// ticketFailure is the failure of a call that got no ticket. The gateway's own credential and
// services verify every instance, so only discovery, which the call's credential makes, can blame
// that credential.
func ticketFailure(err error, managed bool) *outcome.Error {
	wait := time.Second
	var backoff *ticketRefillBackoffError
	if errors.As(err, &backoff) {
		wait = max(wait, backoff.RetryAfter)
	}
	var status *retry.StatusError
	if errors.As(err, &status) {
		wait = max(wait, status.RetryAfter)
	}
	wait = min(wait, time.Minute)
	refused := status != nil && (status.StatusCode == http.StatusUnauthorized || status.StatusCode == http.StatusForbidden)
	verifying := errors.Is(err, ErrVerifierUnavailable)
	switch {
	case refused && (verifying || managed):
		return errConfiguration.After(wait)
	case verifying:
		return errNoInstance.After(wait)
	case errors.Is(err, ErrAttestationFailed), errors.Is(err, ErrGPUAttestationFailed), errors.Is(err, ErrMeasurementPolicy):
		return errVerification.After(wait)
	case refused && status.StatusCode == http.StatusUnauthorized:
		return outcome.New(outcome.AuthenticationError)
	case refused:
		return outcome.New(outcome.PermissionError)
	case status != nil && status.StatusCode == http.StatusTooManyRequests:
		return outcome.New(outcome.RateLimited).After(wait)
	}
	return errNoInstance.After(wait)
}

func configureInvokeRequest(
	request *fasthttp.Request,
	credential *credentialState,
	ticket reservedTicket,
	body []byte,
	stream bool,
	originalPath string,
) {
	request.Header.Reset()
	request.SetRequestURI(credential.api.baseURL.String() + invocationPath)
	request.Header.SetMethod(http.MethodPost)
	request.Header.SetContentType("application/octet-stream")
	request.Header.Set("Authorization", "Bearer "+credential.api.apiKey)
	request.Header.Set("X-Chute-Id", ticket.ChuteID)
	request.Header.Set("X-Instance-Id", ticket.InstanceID)
	request.Header.Set("X-E2E-Nonce", ticket.Value)
	request.Header.Set("X-E2E-Stream", fmt.Sprintf("%t", stream))
	request.Header.Set("X-E2E-Path", originalPath)
	request.Header.Set("X-E2EE-Usage-Passthrough", "false")
	request.SetBodyRaw(body)
}

// refusedByInstance reports Chutes' answers to an invocation that its instance turned away before it
// ran, so that another instance can take it. Their statuses speak of an account or a model.
func refusedByInstance(response *fasthttp.Response) bool {
	if len(response.Body()) == 0 || len(response.Body()) > 4096 {
		return false
	}
	var body struct {
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(response.Body(), &body); err != nil {
		return false
	}
	switch response.StatusCode() {
	case http.StatusForbidden:
		return body.Detail == "Invalid, expired, or already-used nonce"
	case http.StatusNotFound:
		return body.Detail == "Instance not found"
	case http.StatusGone:
		return body.Detail == "Instance is no longer active"
	case http.StatusTooManyRequests:
		return body.Detail == "Instance is at maximum capacity, try again later"
	case http.StatusBadGateway:
		return body.Detail == "Instance requires key exchange, try a different instance"
	default:
		return false
	}
}

func (t *Transport) roundTripUnary(ctx context.Context, credential *credentialState, request *fasthttp.Request, response *fasthttp.Response, ticket reservedTicket, encrypted *encryptedRequest) error {
	err := t.unaryClients.For(ctx).Do(request, response)
	err = requestContextError(ctx, err)
	status := response.StatusCode()
	credential.pools.observeInvoke(
		ticket,
		status,
		parseRetryAfter(string(response.Header.Peek("Retry-After")), time.Now()),
		err,
		err == nil && status == http.StatusForbidden && refusedByInstance(response),
	)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return nil
	}
	plaintext, err := decryptResponse(encrypted.ResponseKey, response.Body())
	if err != nil {
		credential.diagnostics.recordProtocolFailure(ticket.ChuteID)
		return ErrInvalidE2EEResponse
	}
	if err := providerio.AdmitDecrypted(ctx, plaintext); err != nil {
		clear(plaintext)
		return err
	}
	response.SetBodyRaw(plaintext)
	response.Header.SetContentType("application/json")
	response.Header.Del("Content-Encoding")
	response.Header.Del("Transfer-Encoding")
	return nil
}

func (t *Transport) roundTripStream(
	ctx context.Context,
	credential *credentialState,
	request *fasthttp.Request,
	response *fasthttp.Response,
	ticket reservedTicket,
	encrypted *encryptedRequest,
	releaseCredential func(),
) (bool, error) {
	upstream := fasthttp.AcquireResponse()
	err := t.streamClients.For(ctx).Do(request, upstream)
	err = requestContextError(ctx, err)
	if err != nil {
		fasthttp.ReleaseResponse(upstream)
		credential.pools.observeInvoke(ticket, 0, 0, err, false)
		return false, err
	}
	status := upstream.StatusCode()
	retryAfter := parseRetryAfter(string(upstream.Header.Peek("Retry-After")), time.Now())
	if status != http.StatusOK {
		copyRefusal(upstream, response)
		fasthttp.ReleaseResponse(upstream)
		credential.pools.observeInvoke(ticket, status, retryAfter, nil,
			status == http.StatusForbidden && refusedByInstance(response))
		return false, nil
	}
	credential.pools.observeInvoke(ticket, status, retryAfter, nil, false)
	upstream.Header.CopyTo(&response.Header)
	response.SetStatusCode(status)
	response.Header.SetContentType("text/event-stream")
	response.Header.Del("Content-Encoding")
	owned := &ownedInvokeStream{
		source:   upstream.BodyStream(),
		response: upstream,
		onClose:  releaseCredential,
	}
	decrypted := newStreamReader(owned, encrypted.ResponseKey, func() {
		credential.diagnostics.recordProtocolFailure(ticket.ChuteID)
	})
	decrypted.admit = func(data []byte) error { return providerio.AdmitDecrypted(ctx, data) }
	decrypted.observeUsage, _ = ctx.Value(usageObserverKey{}).(func())
	response.SetBodyStream(decrypted, -1)
	return true, nil
}

func requestContextError(ctx context.Context, requestErr error) error {
	if ctx == nil || requestErr == nil {
		return requestErr
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	deadline, ok := ctx.Deadline()
	if ok && !time.Now().Before(deadline) && errors.Is(requestErr, fasthttp.ErrTimeout) {
		// DoDeadline and the context use the same instant. The socket deadline can
		// win the race before ctx.Err is visible, but this is still the caller's
		// deadline and must have the same stable result.
		return context.DeadlineExceeded
	}
	return requestErr
}

type ownedInvokeStream struct {
	source   io.Reader
	response *fasthttp.Response
	onClose  func()
	once     sync.Once
}

func (s *ownedInvokeStream) Read(target []byte) (int, error) {
	if s == nil || s.source == nil {
		return 0, io.EOF
	}
	return s.source.Read(target)
}

func (s *ownedInvokeStream) Close() error {
	var closeErr error
	s.once.Do(func() {
		if closer, ok := s.source.(io.Closer); ok {
			closeErr = closer.Close()
		}
		// Chutes can leave encrypted SSE bytes after its authenticated [DONE].
		// Discard this connection so unread framing cannot contaminate the pool.
		s.response.SetConnectionClose()
		fasthttp.ReleaseResponse(s.response)
		if s.onClose != nil {
			s.onClose()
		}
	})
	return closeErr
}

// copyRefusal copies an answer that is no stream. A body that is too large or that broke off is left
// out, because the status alone refuses the call.
func copyRefusal(source, target *fasthttp.Response) {
	source.Header.CopyTo(&target.Header)
	body, err := io.ReadAll(io.LimitReader(source.BodyStream(), (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		// The unread rest of the body must not reach the next call on this connection.
		source.SetConnectionClose()
		body = nil
	}
	target.SetBodyRaw(body)
}
