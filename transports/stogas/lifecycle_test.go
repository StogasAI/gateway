package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// testDeploymentForRoute resolves an exact deployment selector as a request on the route does.
func testDeploymentForRoute(provider schemas.ModelProvider, deploymentID string, route catalog.Route) (catalog.Deployment, bool) {
	path, body := "/v1/responses", fmt.Sprintf(`{"model":%q,"input":"hi"}`, deploymentID)
	switch route {
	case catalog.RouteChat:
		path, body = "/v1/chat/completions", fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, deploymentID)
	case catalog.RouteMessages:
		path, body = "/v1/messages", fmt.Sprintf(`{"model":%q,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, deploymentID)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body)})
	if err != nil || resolution.Provider != provider {
		return catalog.Deployment{}, false
	}
	return resolution.Deployment, true
}

type statusError struct {
	err        error
	statusCode int
}

func (e *statusError) Error() string { return e.err.Error() }
func (e *statusError) Unwrap() error { return e.err }
func (e *statusError) StatusCode() int {
	return e.statusCode
}

type fakeBillingAuthorizer struct {
	requests    []billing.HoldRequest
	errors      []error
	finalEvents []billing.RequestEvent
	// stops receives each stop of an Azure target, which runs beside the request.
	stops   chan [3]string
	stopErr error
}

func (f *fakeBillingAuthorizer) Authorize(_ context.Context, request billing.HoldRequest) (*billing.Authorization, error) {
	index := len(f.requests)
	f.requests = append(f.requests, request)
	if index < len(f.errors) {
		return nil, f.errors[index]
	}
	return nil, nil
}

func (f *fakeBillingAuthorizer) FinalizeRequest(authorization *billing.Authorization, event *billing.RequestEvent) error {
	f.finalEvents = append(f.finalEvents, *event)
	return nil
}

func (f *fakeBillingAuthorizer) StopAzureTarget(_ context.Context, organizationID, bindingID, observed string) error {
	// A test sets the error once it has received the stop, so the write reads it first.
	err := f.stopErr
	if f.stops != nil {
		f.stops <- [3]string{organizationID, bindingID, observed}
	}
	return err
}

// The limits on input cost, output cost and reasoning tokens read these parts of the hold.
func TestAuthorizeStateHoldsInputCostAndReasoningApart(t *testing.T) {
	held := func(deployment catalog.Deployment) billing.HoldRequest {
		t.Helper()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyRequestID, "11111111-1111-1111-1111-111111111111")
		state := NewState(&catalog.ResolvedRequest{
			Route: catalog.RouteChat, RequestType: schemas.ChatCompletionRequest, Provider: schemas.OpenAI, Model: "gpt-5",
			Deployment: deployment,
		}, "", nil, DefaultAdapter{})
		state.SetTokenCredential(&billing.TokenCredential{ActorUserID: "actor", KeyID: "key", SessionID: "session"})
		state.Hold = HoldEstimate{
			ProviderKey: "openai", ProductKey: "gpt-5", EstimatedUpstreamCostUSD: "0.0425",
			ReservedTokens: HeldTokens{Input: 1200, Output: 800},
			Meters: []catalog.MeterEstimate{
				{MeterKey: billing.MeterInputTokens, AmountUSD: "0.002"},
				{MeterKey: billing.MeterCachedInputTokens, AmountUSD: "0.0005"},
				{MeterKey: billing.MeterOutputTokens, AmountUSD: "0.03"},
				{MeterKey: "openai_web_search_calls", AmountUSD: "0.01"},
			},
		}
		authorizer := &fakeBillingAuthorizer{}
		if err := AuthorizeState(ctx, ctx, authorizer, state, &billing.KeyConfigSnapshot{}, nil, nil); err != nil {
			t.Fatalf("AuthorizeState error = %v", err)
		}
		return authorizer.requests[0]
	}
	request := held(catalog.Deployment{ReasoningSupported: true})
	if request.EstimatedInputCostUSD != "0.0025" || request.Usage.OutputTokens != 800 || request.Usage.ReasoningTokens != 800 {
		t.Fatalf("a reasoning request held input cost %s and usage %#v", request.EstimatedInputCostUSD, request.Usage)
	}
	if request := held(catalog.Deployment{}); request.Usage.ReasoningTokens != 0 || request.Usage.OutputTokens != 800 {
		t.Fatalf("a request that cannot reason held usage %#v", request.Usage)
	}
}

func TestPublicBillingErrorTypes(t *testing.T) {
	for _, tt := range []struct {
		name       string
		err        error
		statusCode int
		wantType   string
		wantCode   string
	}{
		{"insufficient balance", billing.ErrInsufficientBalance, 402, "billing_error", "insufficient_balance"},
		{"key disabled", billing.ErrAPIKeyDisabled, 403, "permission_denied", "key_disabled"},
		{"organization restricted", billing.ErrOrganizationRestricted, 403, "permission_denied", "organization_restricted"},
		{"rate limit", billing.ErrRateLimit, 429, "rate_limit_error", "rate_limit_exceeded"},
		{"gateway unavailable", billing.ErrGatewayUnavailable, 503, "service_unavailable", "gateway_unavailable"},
		{"missing encryption key", customerkey.ErrKey, 400, "invalid_request_error", "encryption_key_required"},
		{"policy work limit", fmt.Errorf("routing filter evaluation failed: %w", policy.ErrPolicyWorkLimit), 400, "invalid_request_error", "policy_work_limit_exceeded"},
		{"invalid decrypted policy", fmt.Errorf("%w: private literal", policy.ErrInvalidConfig), 400, "invalid_request_error", "invalid_request"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := PublicBillingErrorFor(tt.err)
			if got.StatusCode != tt.statusCode || got.Type != tt.wantType || got.Code != tt.wantCode {
				t.Fatalf("PublicBillingErrorFor() = %#v, want status=%d type=%s code=%s", got, tt.statusCode, tt.wantType, tt.wantCode)
			}
		})
	}
}

func TestPublicBillingErrorNeverReturnsPrivateDetails(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want PublicBillingError
	}{
		{"database failure", fmt.Errorf("%w: postgres://private-user:private-password@private-host/database", billing.ErrGatewayUnavailable),
			PublicBillingError{503, "gateway_unavailable", "service_unavailable", "The gateway is temporarily unavailable. Retry the request later."}},
		{"wrapped rejection", fmt.Errorf("%w: balance=123 customer=private", billing.ErrInsufficientBalance),
			PublicBillingError{402, "insufficient_balance", "billing_error", "Insufficient credit. Add funds to your organization to retry this request."}},
		{"unknown error", errors.New("private database query and parameters"),
			PublicBillingError{500, "internal_error", "internal_error", "Internal server error"}},
		{"nil error", nil,
			PublicBillingError{500, "internal_error", "internal_error", "Internal server error"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := PublicBillingErrorFor(tt.err); got != tt.want {
				t.Fatalf("public error = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestBillingUpstreamTargetIncludesCatalogDataBoundaries(t *testing.T) {
	target := func(processing, storage string) *billing.UpstreamTarget {
		return billingUpstreamTarget(&catalog.ResolvedRequest{
			Provider: schemas.Azure,
			Deployment: catalog.Deployment{
				Hosting: "microsoft",
				Upstream: catalog.Upstream{
					DeploymentType: "data_zone_standard_eu",
					Model:          "gpt-5.6-sol",
					ModelFormat:    "OpenAI",
					ModelVersion:   "2026-07-09",
				},
				DataHandling: catalog.DataHandling{ProcessingLocation: processing, StorageLocation: storage},
				Locations:    testPlaces,
			},
		})
	}
	europe := target("eu", "europe")
	if europe == nil ||
		!slices.Equal(europe.ProcessingLocations, []string{"SE", "eu"}) ||
		!slices.Equal(europe.StorageLocations, []string{"CH", "SE", "eu", "europe", "none"}) {
		t.Fatalf("Azure billing target omitted data boundaries: %#v", europe)
	}
	// World and unknown bound nothing, and a catalog that stores nothing makes the account's
	// placement irrelevant, so those send no list, which SQL reads as any place.
	for _, storage := range []string{"world", "unknown", "none"} {
		if boundless := target("world", storage); boundless.ProcessingLocations != nil || boundless.StorageLocations != nil {
			t.Fatalf("boundless target for storage %s listed places: %#v", storage, boundless)
		}
	}
	encoded, err := json.Marshal(target("world", "none"))
	if err != nil || !strings.Contains(string(encoded), `"processingLocations":null,"storageLocations":null`) {
		t.Fatalf("boundless target encoded as %s (%v)", encoded, err)
	}
}

func TestAuthorizeStateForwardsThePairAndReleasesItsCredential(t *testing.T) {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyRequestID, "11111111-1111-1111-1111-111111111111")
	state := NewState(&catalog.ResolvedRequest{
		Route:       catalog.RouteChat,
		RequestType: schemas.ChatCompletionRequest,
		Provider:    schemas.OpenAI,
		Model:       "gpt-5",
	}, "", nil, DefaultAdapter{})
	dashboard := &billing.TokenCredential{ActorUserID: "actor", KeyID: "key", SessionID: "session"}
	state.SetTokenCredential(dashboard)
	state.PreparedCredential = &billing.PreparedCredential{}
	state.Hold = HoldEstimate{ProviderKey: "openai", ProductKey: "gpt-5", EstimatedUpstreamCostUSD: "1000"}
	kept := 0
	state.KeepMemory = func() func() { kept++; return func() {} }
	keys, _ := customerkey.ParseKeys(map[string]string{"default": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"})
	defer keys.Clear()
	keyConfig := &billing.KeyConfigSnapshot{}
	previous := &billing.Authorization{RequestID: "11111111-1111-1111-1111-111111111111"}
	authorizer := &fakeBillingAuthorizer{errors: []error{&statusError{err: billing.ErrInvalidAPIKey, statusCode: 401}}}

	if err := AuthorizeState(ctx, ctx, authorizer, state, keyConfig, keys, previous); !errors.Is(err, billing.ErrInvalidAPIKey) {
		t.Fatalf("AuthorizeState error = %v, want invalid API key", err)
	}
	if len(authorizer.requests) != 1 {
		t.Fatalf("authorizations = %d, want 1", len(authorizer.requests))
	}
	request := authorizer.requests[0]
	if request.Token != dashboard || request.Snapshot != keyConfig || request.EncryptionKeys.Identity() != keys.Identity() ||
		request.Previous != previous || request.ProviderKey != "openai" || request.EstimatedUpstreamCostUSD != "1000" {
		t.Fatalf("hold request = %#v", request)
	}
	// Billing keeps the request's memory through it while a close runs.
	if request.KeepMemory == nil {
		t.Fatal("the hold request cannot keep the request's memory")
	}
	request.KeepMemory()()
	if kept != 1 {
		t.Fatalf("the hold request kept the state's memory %d times", kept)
	}
	if state.PreparedCredential != nil || state.Authorization != nil {
		t.Fatal("a refused pair kept its prepared credential or an authorization")
	}
}

func TestApplyUpstreamCredentialsAllowsManagedAndByokChutes(t *testing.T) {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{UpstreamByok: "stogas", UserID: "user-123"},
			Resolution:    &catalog.ResolvedRequest{Provider: catalog.ProviderChutes},
		},
	}
	if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
		t.Fatalf("ApplyUpstreamCredentials returned error: %v", err)
	}

	byokState := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				UpstreamByok:       "0198f4cc-6c25-7000-8000-000000000001",
				UpstreamByokSecret: "cpk_user",
			},
			Resolution: &catalog.ResolvedRequest{Provider: catalog.ProviderChutes},
		},
	}
	if err := applyUpstreamCredentials(ctx, byokState, nil, cloudSignIns{}); err != nil {
		t.Fatalf("Chutes BYOK returned error: %v", err)
	}
	directKey, ok := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
	if !ok || directKey.Value.GetValue() != "cpk_user" {
		t.Fatalf("Chutes BYOK direct key was not installed: %#v", directKey)
	}
}

// A customer key that names a host secret is still the customer's key. Core's
// NewSecretVar would read "env.CHUTES_API_KEY" from the gateway's environment,
// which holds the managed Chutes key.
func TestGatewayNeverUsesHostCloudCredentials(t *testing.T) {
	if schemas.UseHostCloudCredentials {
		t.Fatal("core may sign upstream requests with the gateway machine's own cloud identity")
	}
}

func TestApplyUpstreamCredentialsSendsHostSecretReferencesLiterally(t *testing.T) {
	t.Setenv("CHUTES_API_KEY", "cpk_stogas_managed")
	for _, secret := range []string{"env.CHUTES_API_KEY", "vault.chutes/api-key"} {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		state := &State{
			Pair: Pair{
				Authorization: &billing.Authorization{
					UpstreamByok:       "0198f4cc-6c25-7000-8000-000000000001",
					UpstreamByokSecret: secret,
				},
				Resolution: &catalog.ResolvedRequest{Provider: catalog.ProviderChutes},
			},
		}
		if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
			t.Fatalf("%s: ApplyUpstreamCredentials returned error: %v", secret, err)
		}
		directKey, ok := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
		if !ok || directKey.Value.GetValue() != secret {
			t.Fatalf("%s: direct key = %q, want the customer's value unchanged", secret, directKey.Value.GetValue())
		}
	}
}

func TestApplyUpstreamCredentialsInstallsBYOKKey(t *testing.T) {
	const byokID = "0198f4cc-6c25-7000-8000-000000000001"
	const upstreamSecret = "sk-upstream-secret"

	for _, provider := range []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic} {
		t.Run(string(provider), func(t *testing.T) {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{
						UpstreamByok:       byokID,
						UpstreamByokSecret: upstreamSecret,
						UserID:             "stogas-user",
					},
					Resolution: &catalog.ResolvedRequest{Provider: provider},
				},
			}

			if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
				t.Fatalf("ApplyUpstreamCredentials returned error: %v", err)
			}
			directKey, ok := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
			if !ok {
				t.Fatalf("BYOK request did not install a direct provider key")
			}
			if directKey.ID != byokID || directKey.Name != byokID {
				t.Fatalf("direct key attribution = %#v, want credential %q", directKey, byokID)
			}
			if directKey.Value.GetValue() != upstreamSecret {
				t.Fatalf("direct key secret was not installed")
			}
			if directKey.Enabled == nil || !*directKey.Enabled {
				t.Fatalf("direct key was not enabled")
			}
		})
	}
}

func TestApplyUpstreamCredentialsUsesPassThroughCredentialHashAttribution(t *testing.T) {
	const upstreamSecret = "sk-upstream-secret"
	const credentialHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				UpstreamByok:       credentialHash,
				UpstreamByokSecret: upstreamSecret,
			},
			Resolution: &catalog.ResolvedRequest{Provider: schemas.OpenAI},
		},
	}

	if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
		t.Fatalf("ApplyUpstreamCredentials returned error: %v", err)
	}
	directKey, ok := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
	if !ok {
		t.Fatal("pass-through request did not install a direct provider key")
	}
	if directKey.ID != credentialHash || directKey.Name != credentialHash {
		t.Fatalf("direct key attribution = %#v, want credential hash", directKey)
	}
	if directKey.Value.GetValue() != upstreamSecret {
		t.Fatal("pass-through secret was not installed")
	}
}

func TestApplyUpstreamCredentialsRejectsIncompleteBYOKAuthorization(t *testing.T) {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				UpstreamByok: "0198f4cc-6c25-7000-8000-000000000001",
			},
			Resolution: &catalog.ResolvedRequest{Provider: schemas.OpenAI},
		},
	}

	if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); !errors.Is(err, billing.ErrByok) {
		t.Fatalf("ApplyUpstreamCredentials error = %v, want BYOK failure", err)
	}
	if directKey := ctx.Value(schemas.BifrostContextKeyDirectKey); directKey != nil {
		t.Fatalf("incomplete BYOK authorization installed direct key: %#v", directKey)
	}
}

func TestApplyUpstreamCredentialsRejectsUnsafeProviderCredential(t *testing.T) {
	for _, secret := range []string{" leading", "trailing ", "line\nbreak", "nul\x00byte", "unicode-é", string([]byte{0x7f})} {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		state := &State{
			Pair: Pair{
				Authorization: &billing.Authorization{
					UpstreamByok:       "0198f4cc-6c25-7000-8000-000000000001",
					UpstreamByokSecret: secret,
				},
				Resolution: &catalog.ResolvedRequest{Provider: schemas.OpenAI},
			},
		}

		if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); !errors.Is(err, billing.ErrByok) {
			t.Fatalf("credential %q: ApplyUpstreamCredentials error = %v, want BYOK failure", secret, err)
		}
		if directKey := ctx.Value(schemas.BifrostContextKeyDirectKey); directKey != nil {
			t.Fatalf("credential %q installed direct key: %#v", secret, directKey)
		}
	}
}

func TestDefaultAdapterCalculateUpstreamCostUsesSignals(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					"input_tokens":  {"per_mill_tokens": "1000000"},
					"output_tokens": {"per_mill_tokens": "2000000"},
				}},
			},
		},
		Signals: &StandardSignals{Prompt: 1000, Completion: 2000},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "5000" {
		t.Fatalf("expected signal-derived final cost 5000, got %s", state.UpstreamCostUSD)
	}
	if len(state.FinalMeters) != 2 {
		t.Fatalf("expected final price to retain two pricing meters, got %#v", state.FinalMeters)
	}
	if state.FinalMeters[0].MeterKey != billing.MeterInputTokens || state.FinalMeters[0].RateKey != billing.RatePerMillionTokens || state.FinalMeters[0].AmountUSD != "1000" {
		t.Fatalf("unexpected input final meter %#v", state.FinalMeters[0])
	}
	if state.FinalMeters[1].MeterKey != billing.MeterOutputTokens || state.FinalMeters[1].RateKey != billing.RatePerMillionTokens || state.FinalMeters[1].AmountUSD != "4000" {
		t.Fatalf("unexpected output final meter %#v", state.FinalMeters[1])
	}
}

func TestCalculateUpstreamCostPartitionsEveryInputAndOutputCategoryExactlyOnce(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
		billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "100000"},
		billing.MeterCacheWriteInputTokens:   {billing.RatePerMillionTokens: "1250000"},
		billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
		billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
		billing.MeterOutputTokens:            {billing.RatePerMillionTokens: "3000000"},
		billing.MeterReasoningTokens:         {billing.RatePerMillionTokens: "4000000"},
	}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
		},
		Signals: &StandardSignals{
			Prompt:       1000,
			Cached:       100,
			CacheWrite:   50,
			CacheWrite5m: 200,
			CacheWrite1h: 300,
			Completion:   100,
			Reasoning:    40,
		},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	wantQuantities := map[string]string{
		billing.MeterInputTokens:             "350",
		billing.MeterCachedInputTokens:       "100",
		billing.MeterCacheWriteInputTokens:   "50",
		billing.MeterCacheWrite5mInputTokens: "200",
		billing.MeterCacheWrite1hInputTokens: "300",
		billing.MeterOutputTokens:            "60",
		billing.MeterReasoningTokens:         "40",
	}
	for meterKey, want := range wantQuantities {
		meter := findMeterEstimate(state.FinalMeters, meterKey)
		if meter == nil || meter.Quantity != want || meter.HoldRequired {
			t.Fatalf("%s meter = %#v, want quantity %s", meterKey, meter, want)
		}
	}
	if state.UpstreamCostUSD != "1612.5" {
		t.Fatalf("exact partition cost = %s, want 1612.5; meters=%#v", state.UpstreamCostUSD, state.FinalMeters)
	}
}

func TestCalculateUpstreamCostKeepsUsablePromptWhenCacheBreakdownIsImpossible(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens:           {billing.RatePerMillionTokens: "1000000"},
				billing.MeterCachedInputTokens:     {billing.RatePerMillionTokens: "100000"},
				billing.MeterCacheWriteInputTokens: {billing.RatePerMillionTokens: "1250000"},
			}}},
		},
		Signals: &StandardSignals{Prompt: 100, Cached: 80, CacheWrite: 30},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "100" {
		t.Fatalf("final cost = %s, want 100 from the usable aggregate prompt; meters=%#v", state.UpstreamCostUSD, state.FinalMeters)
	}
	if meter := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens); meterQuantity(meter) != "100" {
		t.Fatalf("ordinary input meter = %#v, want quantity 100", meter)
	}
	for _, meterKey := range []string{billing.MeterCachedInputTokens, billing.MeterCacheWriteInputTokens} {
		if meter := findMeterEstimate(state.FinalMeters, meterKey); meter != nil {
			t.Fatalf("invalid cache detail must be discarded, got %s meter %#v", meterKey, meter)
		}
	}
	if savings, err := cacheReadSavingsUSD(state); err != nil || savings == nil || *savings != "0" {
		t.Fatalf("cache savings = %#v, %v; want 0", savings, err)
	}
}

func TestCalculateUpstreamCostBillsContradictoryReasoningAsOutput(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterOutputTokens:    {billing.RatePerMillionTokens: "1000000"},
				billing.MeterReasoningTokens: {billing.RatePerMillionTokens: "4000000"},
			}}},
		},
		Signals: &StandardSignals{Completion: 100, Reasoning: 150},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "100" {
		t.Fatalf("final cost = %s, want 100 for the completion total at the output rate; meters=%#v", state.UpstreamCostUSD, state.FinalMeters)
	}
	if meter := findMeterEstimate(state.FinalMeters, billing.MeterOutputTokens); meterQuantity(meter) != "100" {
		t.Fatalf("output meter = %#v, want quantity 100", meter)
	}
	if meter := findMeterEstimate(state.FinalMeters, billing.MeterReasoningTokens); meter != nil {
		t.Fatalf("a reasoning count above the completion total must not bill, got %#v", meter)
	}
}

func TestCalculateUpstreamCostKeepsUnpricedCacheDetailsAsOrdinaryInput(t *testing.T) {
	tests := []struct {
		name    string
		signals *StandardSignals
	}{
		{name: "cache read", signals: &StandardSignals{Prompt: 100, Cached: 100}},
		{name: "generic cache write", signals: &StandardSignals{Prompt: 100, CacheWrite: 100}},
		{name: "five-minute cache write", signals: &StandardSignals{Prompt: 100, CacheWrite5m: 100}},
		{name: "one-hour cache write", signals: &StandardSignals{Prompt: 100, CacheWrite1h: 100}},
		{name: "12-hour cache write", signals: &StandardSignals{Prompt: 100, CacheWrite12h: 100}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := &State{
				Pair: Pair{
					Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
						billing.MeterInputTokens: {billing.RatePerMillionTokens: "1000000"},
					}}},
				},
				Signals: tt.signals,
			}
			cost, err := calculateBaseUpstreamCost(state, nil)
			if err != nil {
				t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
			}
			if cost != "100" || meterQuantity(findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)) != "100" {
				t.Fatalf("unpriced cache detail changed ordinary input billing: cost=%s meters=%#v", cost, state.FinalMeters)
			}
			for _, meterKey := range []string{
				billing.MeterCachedInputTokens,
				billing.MeterCacheWriteInputTokens,
				billing.MeterCacheWrite5mInputTokens,
				billing.MeterCacheWrite1hInputTokens,
				billing.MeterCacheWrite12hInputTokens,
			} {
				if meter := findMeterEstimate(state.FinalMeters, meterKey); meter != nil {
					t.Fatalf("unpriced cache detail produced %s meter %#v", meterKey, meter)
				}
			}
			savings, savingsErr := cacheReadSavingsUSD(state)
			overhead, overheadErr := cacheWriteOverheadUSD(state)
			if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil || *savings != "0" || *overhead != "0" {
				t.Fatalf("unpriced cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
			}
		})
	}
}

func TestCalculateUpstreamCostSelectsContextTierFromActualUsage(t *testing.T) {
	// Keep the universal estimate below the pricing threshold, then report
	// actual usage above it. Settlement must change tiers and charge above hold.
	const longPrompt = 272001 // gpt-5.5 charges more above 272K prompt tokens
	longText := strings.Repeat("a", longPrompt)
	body := []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"` + longText + `"}],"max_completion_tokens":16}`)
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   body,
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	for _, meterKey := range []string{billing.MeterInputTokens, billing.MeterOutputTokens} {
		holdMeter := findMeterEstimate(state.Hold.Meters, meterKey)
		if holdMeter == nil || !holdMeter.HoldRequired {
			t.Fatalf("expected an authorized hold meter for %s, got %#v in %#v", meterKey, holdMeter, state.Hold.Meters)
		}
	}

	state.Signals = &StandardSignals{Prompt: 1000, Completion: 2000}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost below threshold returned error: %v", err)
	}
	for _, meterKey := range []string{billing.MeterInputTokens, billing.MeterOutputTokens} {
		finalMeter := findMeterEstimate(state.FinalMeters, meterKey)
		if finalMeter == nil || finalMeter.RateKey != billing.RatePerMillionTokens || finalMeter.HoldRequired {
			t.Fatalf("expected low-context final meter for %s, got %#v in %#v", meterKey, finalMeter, state.FinalMeters)
		}
	}

	state.Signals = &StandardSignals{Prompt: longPrompt, Completion: 1}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost above threshold returned error: %v", err)
	}
	for _, meterKey := range []string{billing.MeterInputTokens, billing.MeterOutputTokens} {
		finalMeter := findMeterEstimate(state.FinalMeters, meterKey)
		if finalMeter == nil || finalMeter.RateKey != "per_mill_context_gt_272k" || finalMeter.HoldRequired {
			t.Fatalf("expected high-context final meter for %s, got %#v in %#v", meterKey, finalMeter, state.FinalMeters)
		}
	}
	if state.UpstreamCostUSD != "2.720055" || findMeterEstimate(state.FinalMeters, billing.MeterInputTokens).Quantity != "272001" {
		t.Fatalf("actual high-context usage was limited by its estimate: cost=%s meters=%#v", state.UpstreamCostUSD, state.FinalMeters)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) >= 0 {
		t.Fatal("fixture must exercise usage above the local hold estimate")
	}

	state.Signals = &StandardSignals{Prompt: 1000, Completion: longPrompt}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost large output returned error: %v", err)
	}
	for _, meterKey := range []string{billing.MeterInputTokens, billing.MeterOutputTokens} {
		finalMeter := findMeterEstimate(state.FinalMeters, meterKey)
		if finalMeter == nil || finalMeter.RateKey != billing.RatePerMillionTokens {
			t.Fatalf("expected normal-context final meter for large output %s, got %#v in %#v", meterKey, finalMeter, state.FinalMeters)
		}
	}
}

func TestCalculateUpstreamCostRetainsExplicitlyFreeCacheUsage(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens:       {billing.RatePerMillionTokens: "2"},
		billing.MeterCachedInputTokens: {billing.RatePerMillionTokens: "0"},
	}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
			Hold: HoldEstimate{Meters: billing.AppendTokenMeterCost(nil, pricing,
				billing.MeterInputTokens, 1000, true, billing.TokenRateHighest), EstimatedUpstreamCostUSD: "0.002"},
		},
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		PromptTokens:        1000,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{CachedReadTokens: 300},
	})
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if state.UpstreamCostUSD != "0.0014" {
		t.Fatalf("free cached tokens were charged: %s", state.UpstreamCostUSD)
	}
	cached := findMeterEstimate(state.FinalMeters, billing.MeterCachedInputTokens)
	if cached == nil || cached.Quantity != "300" || cached.RateUSD != "0" || cached.AmountUSD != "0" {
		t.Fatalf("missing free cache usage: %#v", state.FinalMeters)
	}
	savings, err := cacheReadSavingsUSD(state)
	if err != nil || savings == nil || *savings != "0.0006" {
		t.Fatalf("free cache savings = %v, %v", savings, err)
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		PromptTokens:        1000,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{CachedReadTokens: 1000},
	})
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if state.Signals == nil || len(state.FinalMeters) != 1 || state.UpstreamCostUSD != "0" {
		t.Fatalf("zero-cost usage was discarded: %#v", state.FinalMeters)
	}
	delete(pricing, billing.MeterCachedInputTokens)
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if state.UpstreamCostUSD != "0.002" || findMeterEstimate(state.FinalMeters, billing.MeterCachedInputTokens) != nil {
		t.Fatalf("missing rate became a free rate: %s, %#v", state.UpstreamCostUSD, state.FinalMeters)
	}
}

func TestCalculateUpstreamCostPartitionsReasoningFromAggregateOutputWithoutDoubleCounting(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					"input_tokens":  {"per_mill_tokens": "1000000"},
					"output_tokens": {"per_mill_tokens": "2000000"},
				}},
			},
		},
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		PromptTokens:     1000,
		CompletionTokens: 250,
		TotalTokens:      1250,
		CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
			TextTokens:               40,
			ReasoningTokens:          180,
			RejectedPredictionTokens: 20,
			AcceptedPredictionTokens: 10,
		},
	})
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "1500" {
		t.Fatalf("expected aggregate-token final cost 1500, got %s", state.UpstreamCostUSD)
	}
	if len(state.FinalMeters) != 3 {
		t.Fatalf("expected three final meters, got %#v", state.FinalMeters)
	}
	output := findMeterEstimate(state.FinalMeters, billing.MeterOutputTokens)
	if output == nil || output.Quantity != "70" || output.AmountUSD != "140" {
		t.Fatalf("expected non-reasoning output partition, got %#v", state.FinalMeters)
	}
	reasoning := findMeterEstimate(state.FinalMeters, billing.MeterReasoningTokens)
	if reasoning == nil || reasoning.Quantity != "180" || reasoning.AmountUSD != "360" {
		t.Fatalf("expected reasoning partition at the output fallback rate, got %#v", state.FinalMeters)
	}
}

func TestCalculateUpstreamCostUsesExplicitReasoningRateAndHoldReservesTheHigherOutputRate(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterOutputTokens:    {billing.RatePerMillionTokens: "2000000"},
		billing.MeterReasoningTokens: {billing.RatePerMillionTokens: "5000000"},
	}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
		},
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		CompletionTokens: 250,
		CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
			ReasoningTokens: 180,
		},
	})
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "1040" {
		t.Fatalf("expected distinct output and reasoning rates to cost 1040, got %s", state.UpstreamCostUSD)
	}
	reasoning := findMeterEstimate(state.FinalMeters, billing.MeterReasoningTokens)
	if reasoning == nil || reasoning.Quantity != "180" || reasoning.AmountUSD != "900" {
		t.Fatalf("expected explicit reasoning rate, got %#v", state.FinalMeters)
	}
	holdMeters := appendOutputTokenHoldCost(nil, pricing, 250)
	if len(holdMeters) != 1 || holdMeters[0].MeterKey != billing.MeterReasoningTokens || holdMeters[0].AmountUSD != "1250" {
		t.Fatalf("expected the output cap held at the higher reasoning rate, got %#v", holdMeters)
	}
	outputOnly := catalog.Pricing{
		billing.MeterOutputTokens: {billing.RatePerMillionTokens: "2000000"},
	}
	withFallback := billing.WithReasoningTokenFallback(outputOnly)
	if _, exists := outputOnly[billing.MeterReasoningTokens]; exists {
		t.Fatal("reasoning fallback mutated catalog pricing")
	}
	if withFallback[billing.MeterReasoningTokens][billing.RatePerMillionTokens] != "2000000" {
		t.Fatalf("reasoning fallback did not inherit output pricing: %#v", withFallback)
	}
	fallbackHold := appendOutputTokenHoldCost(nil, withFallback, 250)
	if len(fallbackHold) != 1 || fallbackHold[0].MeterKey != billing.MeterOutputTokens || fallbackHold[0].AmountUSD != "500" {
		t.Fatalf("equal fallback rates should retain the output hold meter, got %#v", fallbackHold)
	}
}

func TestSignalsFromUsageFallsBackWhenProviderAggregateUsageIsPartial(t *testing.T) {
	t.Run("total derived completion", func(t *testing.T) {
		signals := signalsFromUsage(&schemas.BifrostLLMUsage{
			PromptTokens: 100,
			TotalTokens:  175,
			CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
				ReasoningTokens: 50,
			},
		})
		if signals == nil || signals.Prompt != 100 || signals.Completion != 75 || signals.Reasoning != 50 {
			t.Fatalf("signalsFromUsage() = %#v, want prompt=100 completion=75 reasoning=50", signals)
		}
	})

	t.Run("detail derived completion", func(t *testing.T) {
		signals := signalsFromUsage(&schemas.BifrostLLMUsage{
			PromptTokens: 100,
			CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
				TextTokens:               4,
				ReasoningTokens:          50,
				RejectedPredictionTokens: 6,
			},
		})
		if signals == nil || signals.Prompt != 100 || signals.Completion != 60 || signals.Reasoning != 50 {
			t.Fatalf("signalsFromUsage() = %#v, want prompt=100 completion=60 reasoning=50", signals)
		}
	})
}

func TestCalculateUpstreamCostIgnoresImpossibleReasoningDetailAndKeepsCompletion(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterOutputTokens: {billing.RatePerMillionTokens: "2000000"},
			}}},
		},
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		CompletionTokens: 10,
		CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
			ReasoningTokens: 20,
		},
	})
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	output := findMeterEstimate(state.FinalMeters, billing.MeterOutputTokens)
	if output == nil || output.Quantity != "10" || output.AmountUSD != "20" {
		t.Fatalf("usable completion aggregate was not retained: %#v", state.FinalMeters)
	}
	if findMeterEstimate(state.FinalMeters, billing.MeterReasoningTokens) != nil {
		t.Fatalf("impossible reasoning detail was priced: %#v", state.FinalMeters)
	}
}

func TestDefaultAdapterCalculateUpstreamCostDoesNotChargeWithoutUsage(t *testing.T) {
	tests := []struct {
		name       string
		statusCode *int
		message    string
	}{
		{name: "bad request", statusCode: lifecycleIntPtr(400), message: "messages.0.content is required"},
		{name: "request too large", statusCode: lifecycleIntPtr(413), message: "request exceeds maximum size"},
		{name: "bad request budget parameter", statusCode: lifecycleIntPtr(400), message: "task_budget.total is below the provider minimum"},
		{name: "bad request rate limit parameter", statusCode: lifecycleIntPtr(400), message: "rate_limit field is not valid for this model"},
		{name: "bad request timeout parameter", statusCode: lifecycleIntPtr(400), message: "timeout parameter is not supported"},
		{name: "bad request network option", statusCode: lifecycleIntPtr(400), message: "network setting is invalid"},
		{name: "conversion failure without status", message: "failed to marshal request: missing required field messages"},
		{name: "missing required field without status", message: "missing required 'type' field in ResponsesTool"},
		{name: "nil bifrost request without status", message: "bifrost request cannot be nil"},
		{name: "unsupported request without status", message: "unsupported request type: responses_stream"},
		{name: "provider auth", statusCode: lifecycleIntPtr(401), message: "provider API key invalid"},
		{name: "provider permission policy", statusCode: lifecycleIntPtr(403), message: "organization policy disabled provider access"},
		{name: "cataloged provider model not found", statusCode: lifecycleIntPtr(404), message: "model not found"},
		{name: "provider rate limit", statusCode: lifecycleIntPtr(429), message: "rate_limit exceeded"},
		{name: "provider network failure", message: "dial tcp: connection refused"},
		{name: "provider server failure", statusCode: lifecycleIntPtr(500), message: "provider failed"},
		{name: "provider server invalid request wording", statusCode: lifecycleIntPtr(500), message: "provider invalid request processor failed"},
		{name: "provider safety backend failure", statusCode: lifecycleIntPtr(500), message: "provider safety service unavailable"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("123")},
				},
				BifrostError: &schemas.BifrostError{
					StatusCode: tt.statusCode,
					Error: &schemas.ErrorField{
						Message: tt.message,
					},
				},
			}
			if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if state.UpstreamCostUSD != billing.ZeroChargeUSD {
				t.Fatalf("UpstreamCostUSD = %s, want 0", state.UpstreamCostUSD)
			}
			if len(state.FinalMeters) != 0 {
				t.Fatalf("no-usage request produced final meters: %#v", state.FinalMeters)
			}
		})
	}
}

func TestDefaultAdapterCalculateUpstreamCostReturnsHoldWithoutUsage(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterOutputTokens: {billing.RatePerMillionTokens: "1000000"},
			}}},
			Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("123")},
			Hold: HoldEstimate{Meters: []catalog.MeterEstimate{{
				MeterKey:     billing.MeterOutputTokens,
				RateKey:      billing.RatePerMillionTokens,
				RateUSD:      "1000000",
				Quantity:     "123",
				AmountUSD:    "123",
				HoldRequired: true,
			}}},
		},
		Signals: &StandardSignals{},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != billing.ZeroChargeUSD {
		t.Fatalf("UpstreamCostUSD = %s, want 0", state.UpstreamCostUSD)
	}
	if len(state.FinalMeters) != 0 {
		t.Fatalf("no-usage request produced final meters: %#v", state.FinalMeters)
	}
}

func TestCalculateBaseUpstreamCostChargesProviderMetersWithoutTokenUsage(t *testing.T) {
	const meterKey = "provider_tool_calls"
	pricing := catalog.Pricing{
		meterKey: {billing.RatePerThousandCalls: "1000"},
	}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
			Hold: HoldEstimate{Meters: []catalog.MeterEstimate{{
				MeterKey:     meterKey,
				Quantity:     "1",
				HoldRequired: true,
			}},
			},
		},
	}
	extraMeters := billing.AppendCallMeterCost(nil, pricing, meterKey, 1, false)
	cost, err := calculateBaseUpstreamCost(state, extraMeters)
	if err != nil {
		t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
	}
	if cost != "1" || len(state.FinalMeters) != 1 || state.FinalMeters[0].Quantity != "1" {
		t.Fatalf("provider meter was not billed independently: cost=%s meters=%#v", cost, state.FinalMeters)
	}
}

func TestDefaultAdapterCalculateUpstreamCostChargesReportedUsageWithProviderError(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens:  {billing.RatePerMillionTokens: "1000000"},
					billing.MeterOutputTokens: {billing.RatePerMillionTokens: "2000000"},
				}},
			},
		},
		BifrostError: &schemas.BifrostError{
			StatusCode: lifecycleIntPtr(500),
			Error:      &schemas.ErrorField{Message: "provider failed after returning usage"},
		},
		Signals: &StandardSignals{Prompt: 1000, Completion: 250},
	}

	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "1500" {
		t.Fatalf("UpstreamCostUSD = %s, want usage-derived 1500", state.UpstreamCostUSD)
	}
	if len(state.FinalMeters) != 2 {
		t.Fatalf("expected usage-derived final meters despite provider error, got %#v", state.FinalMeters)
	}
	if state.FinalMeters[0].MeterKey != billing.MeterInputTokens || state.FinalMeters[0].AmountUSD != "1000" {
		t.Fatalf("unexpected input final meter %#v", state.FinalMeters[0])
	}
	if state.FinalMeters[1].MeterKey != billing.MeterOutputTokens || state.FinalMeters[1].AmountUSD != "500" {
		t.Fatalf("unexpected output final meter %#v", state.FinalMeters[1])
	}
}

func TestEveryTelemetryErrorCategoryIsIndependentOfBestEffortSettlement(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		errorType  string
		code       string
		wantStatus string
	}{
		{name: "authentication", statusCode: 401, wantStatus: "authentication_error"},
		{name: "permission", statusCode: 403, wantStatus: "permission_error"},
		{name: "quota through rate HTTP status", statusCode: 429, code: "insufficient_quota", wantStatus: "over_budget"},
		{name: "rate limit", statusCode: 429, errorType: "rate_limit_error", wantStatus: "rate_limited"},
		{name: "cancellation", statusCode: 499, errorType: schemas.RequestCancelled, wantStatus: "cancelled"},
		{name: "timeout", statusCode: 504, errorType: schemas.RequestTimedOut, wantStatus: "timeout"},
		{name: "content filter", statusCode: 400, code: "content_filter", wantStatus: "content_filter"},
		{name: "invalid request", statusCode: 400, errorType: "invalid_request_error", wantStatus: "invalid_request"},
		{name: "server failure", statusCode: 500, errorType: "api_error", wantStatus: "provider_error"},
		{name: "unknown future rejection", statusCode: 418, errorType: "future_error", wantStatus: "provider_error"},
	}
	pricing := catalog.Pricing{
		billing.MeterInputTokens:           {billing.RatePerMillionTokens: "1000000"},
		billing.MeterCachedInputTokens:     {billing.RatePerMillionTokens: "100000"},
		billing.MeterCacheWriteInputTokens: {billing.RatePerMillionTokens: "1250000"},
		billing.MeterOutputTokens:          {billing.RatePerMillionTokens: "2000000"},
	}
	usage := &schemas.BifrostLLMUsage{
		PromptTokens:     100,
		CompletionTokens: 20,
		TotalTokens:      120,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{
			CachedReadTokens:  10,
			CachedWriteTokens: 20,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			providerErr := &schemas.BifrostError{
				StatusCode: &tt.statusCode,
				Error:      &schemas.ErrorField{Message: "untrusted provider message"},
				ExtraFields: schemas.BifrostErrorExtraFields{
					BilledUsage: usage,
				},
			}
			if tt.errorType != "" {
				providerErr.Error.Type = &tt.errorType
			}
			if tt.code != "" {
				providerErr.Error.Code = &tt.code
			}
			if got := billing.NormalizeUpstreamStatus(providerErr); got != tt.wantStatus {
				t.Fatalf("normalized status = %q, want %q", got, tt.wantStatus)
			}

			withUsage := &State{
				Pair: Pair{
					Adapter: OpenAIAdapter{},
					Resolution: &catalog.ResolvedRequest{
						Provider:   schemas.OpenAI,
						Route:      catalog.RouteChat,
						Deployment: catalog.Deployment{Pricing: pricing},
					},
				},
			}
			if err := withUsage.Adapter.IngestResponse(withUsage, nil, providerErr); err != nil {
				t.Fatalf("IngestResponse returned error: %v", err)
			}
			if err := withUsage.Adapter.CalculateUpstreamCost(withUsage); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if withUsage.UpstreamCostUSD != "136" {
				t.Fatalf("usage-backed cost = %s, want 136; meters=%#v", withUsage.UpstreamCostUSD, withUsage.FinalMeters)
			}
			savings, savingsErr := cacheReadSavingsUSD(withUsage)
			overhead, overheadErr := cacheWriteOverheadUSD(withUsage)
			if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil || *savings != "9" || *overhead != "5" {
				t.Fatalf("usage-backed cache economics = %#v/%#v (%v/%v), want 9/5", savings, overhead, savingsErr, overheadErr)
			}

			withoutUsage := &State{
				Pair: Pair{
					Resolution: &catalog.ResolvedRequest{Provider: schemas.OpenAI, Deployment: catalog.Deployment{Pricing: pricing}},
				},
				BifrostError: providerErr,
			}
			providerErr.ExtraFields.BilledUsage = nil
			if err := (DefaultAdapter{}).CalculateUpstreamCost(withoutUsage); err != nil {
				t.Fatalf("zero-usage CalculateUpstreamCost returned error: %v", err)
			}
			if withoutUsage.UpstreamCostUSD != billing.ZeroChargeUSD || len(withoutUsage.FinalMeters) != 0 {
				t.Fatalf("zero-usage error was charged: cost=%s meters=%#v", withoutUsage.UpstreamCostUSD, withoutUsage.FinalMeters)
			}
			providerErr.ExtraFields.BilledUsage = usage
		})
	}
}

func TestNoUsageClientErrorHasNoFinalMeters(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterOutputTokens: {billing.RatePerMillionTokens: "2000000"},
			}}},
			Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("2000")},
			Hold: HoldEstimate{
				EstimatedUpstreamCostUSD: "2000",
				Meters: []catalog.MeterEstimate{{
					MeterKey:     billing.MeterOutputTokens,
					RateKey:      billing.RatePerMillionTokens,
					RateUSD:      "2000000",
					Quantity:     "1000",
					AmountUSD:    "2000",
					HoldRequired: true,
				}},
			},
		},
		BifrostError: &schemas.BifrostError{
			StatusCode: lifecycleIntPtr(400),
			Error:      &schemas.ErrorField{Message: "messages.0.content is required"},
		},
	}

	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != billing.ZeroChargeUSD {
		t.Fatalf("UpstreamCostUSD = %s, want 0", state.UpstreamCostUSD)
	}
	if len(state.FinalMeters) != 0 {
		t.Fatalf("no-usage request produced final meters: %#v", state.FinalMeters)
	}

	pricing := metersForState(state)
	if len(pricing) != 0 {
		t.Fatalf("no-usage request produced pricing: %#v", pricing)
	}
}

func lifecycleIntPtr(value int) *int {
	return &value
}

func TestCalculateUpstreamCostUsesActualOpenAIServiceTierWhenExplicitTierReturned(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"openai-gpt-5.5-2026-04-23-fast","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	state.ActualTier = catalog.TierFast
	state.Signals = &StandardSignals{Prompt: 1000}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "0.0125" {
		t.Fatalf("expected Fast input pricing from returned priority tier, got %s", state.UpstreamCostUSD)
	}
}

func TestOpenAIFastDowngradeUsesActualDeploymentForBillingAndEvidence(t *testing.T) {
	for _, attemptCount := range []int{1, 2} {
		t.Run(strconv.Itoa(attemptCount), func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(`{"model":"openai-gpt-5.5-2026-04-23-fast","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			actualTier := schemas.BifrostServiceTierDefault
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			inputTokens, hasInputHold := tokenHoldCapacity(state, true)
			if !hasInputHold || inputTokens <= 0 {
				t.Fatalf("missing input-token authorization: %#v", state.Hold.Meters)
			}
			response := validUnaryChatProviderResponse()
			response.Model = resolution.Model
			response.ServiceTier = &actualTier
			response.Usage = &schemas.BifrostLLMUsage{PromptTokens: inputTokens, TotalTokens: inputTokens}
			response.ExtraFields = schemas.BifrostResponseExtraFields{
				OriginalModelRequested: "unpriced-alias",
				ResolvedModelUsed:      "unpriced-alias",
			}
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: response}, nil); err != nil {
				t.Fatalf("IngestResponse returned error: %v", err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			input := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)
			if input == nil || input.RateUSD != "5" || input.Quantity != strconv.Itoa(inputTokens) {
				t.Fatalf("expected downgraded standard input pricing, got %#v", state.FinalMeters)
			}
			actual := ExecutionDeployment(state)
			if actual.ID != "openai-gpt-5.5-2026-04-23" {
				t.Fatalf("actual deployment = %q, want standard", actual.ID)
			}

			authorizer := &fakeBillingAuthorizer{}
			authorizedBilledCostUSD, err := billing.ParseUSD(state.Hold.EstimatedUpstreamCostUSD)
			if err != nil {
				t.Fatalf("invalid hold amount %q", state.Hold.EstimatedUpstreamCostUSD)
			}
			state.Authorization = &billing.Authorization{
				AuthorizedBilledCostUSD: authorizedBilledCostUSD,
				CreatedAt:               time.Now().UTC(),
				ProviderKey:             "openai",
				ProductKey:              resolution.Deployment.ID,
				RequestID:               "fast-downgrade",
			}
			state.RequestType = string(schemas.ChatCompletionRequest)
			state.StartedAt = time.Now().UTC()
			if attemptCount == 2 {
				first := state.beginProviderAttempt(state.StartedAt)
				state.finishProviderAttempt(first, state.StartedAt.Add(time.Millisecond), nil, &schemas.BifrostError{Error: &schemas.ErrorField{Message: "retry"}})
			}
			state.beginProviderAttempt(state.StartedAt.Add(2 * time.Millisecond))
			FinalizeState(context.Background(), authorizer, state)
			if len(authorizer.finalEvents) != 1 {
				t.Fatalf("final events = %d, want 1", len(authorizer.finalEvents))
			}
			if got := authorizer.finalEvents[0].ProviderAttempts[attemptCount-1].CatalogChainHash; string(got) != actual.ChainHash || string(got) == resolution.Deployment.ChainHash {
				t.Fatalf("final chain = %v, want the actual standard-tier chain %s", got, actual.ChainHash)
			}
			if served := FinalMetadata(state).ProviderAttempts; len(served) != attemptCount || string(served[attemptCount-1].CatalogChainHash) != actual.ChainHash {
				t.Fatalf("response metadata lost the catalog identity: %#v", served)
			}
			attempts := authorizer.finalEvents[0].ProviderAttempts
			if len(attempts) != attemptCount || string(attempts[attemptCount-1].ResolvedCatalogChainHash) != resolution.Deployment.ChainHash {
				t.Fatalf("original Fast selection was lost: %#v", attempts)
			}
			// Each attempt names the deployment of its own chain.
			if ran := attempts[attemptCount-1].Deployment; string(ran) != actual.ID {
				t.Fatalf("final deployment = %q, want the actual standard-tier deployment %s", ran, actual.ID)
			}
			if attemptCount == 2 && (attempts[0].ResolvedCatalogChainHash != "" || string(attempts[0].Deployment) != resolution.Deployment.ID) {
				t.Fatalf("the first attempt changed its selection: %#v", attempts[0])
			}
		})
	}
}

func TestOpenAIFastHoldCoversActualPriorityServiceTier(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"openai-gpt-5.5-2026-04-23-fast","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":128}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	state.ActualTier = catalog.TierFast
	state.Signals = &StandardSignals{
		Prompt:     resolution.InputTokenLimit(),
		Completion: resolution.OutputTokenLimit(),
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("Fast hold must cover the returned priority-tier cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
	if state.Hold.ProductKey != "openai-gpt-5.5-2026-04-23-fast" {
		t.Fatalf("expected Fast deployment hold product key, got %#v", state.Hold)
	}
}

func TestOpenAIDefaultAndAutoUseExplicitStandardTier(t *testing.T) {
	for _, item := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat omitted",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`,
		},
		{
			name: "chat auto",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"service_tier":"auto","max_completion_tokens":16}`,
		},
		{
			name: "chat default",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"service_tier":"default","max_completion_tokens":16}`,
		},
		{
			name: "responses omitted",
			path: "/v1/responses",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16}`,
		},
		{
			name: "responses auto",
			path: "/v1/responses",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","service_tier":"auto","max_output_tokens":16}`,
		},
		{
			name: "responses default",
			path: "/v1/responses",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","service_tier":"default","max_output_tokens":16}`,
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   item.path,
				Body:   []byte(item.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch item.path {
			case "/v1/chat/completions":
				if bifrostReq.ChatRequest == nil ||
					bifrostReq.ChatRequest.Params.ServiceTier == nil ||
					*bifrostReq.ChatRequest.Params.ServiceTier != schemas.BifrostServiceTierDefault {
					t.Fatalf("expected default OpenAI chat deployment to send explicit default tier, got %#v", bifrostReq)
				}
			case "/v1/responses":
				if bifrostReq.ResponsesRequest == nil ||
					bifrostReq.ResponsesRequest.Params.ServiceTier == nil ||
					*bifrostReq.ResponsesRequest.Params.ServiceTier != schemas.BifrostServiceTierDefault {
					t.Fatalf("expected default OpenAI Responses deployment to send explicit default tier, got %#v", bifrostReq)
				}
			default:
				t.Fatalf("unhandled test path %q", item.path)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			if state.Hold.ProductKey != "openai-gpt-5.5-2026-04-23" {
				t.Fatalf("expected default deployment hold product key, got %#v", state.Hold)
			}
			defaultInput := findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens)
			if defaultInput == nil || defaultInput.RateKey != billing.RatePerMillionTokens || defaultInput.RateUSD != "5" {
				t.Fatalf("a short request's hold must use the standard input rate: %#v", state.Hold.Meters)
			}
		})
	}
}

// Settlement prices tokens at the tier that the reported prompt reaches, so a hold prices
// them at the tier that its own input reaches.
func TestOpenAIHoldPricesTokensAtTheTierOfItsInput(t *testing.T) {
	for _, item := range []struct {
		name, body, input, output string
	}{
		{
			name:   "short input",
			body:   `{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16}`,
			input:  "5",
			output: "30",
		},
		{
			name:   "forty calls' content passes 272,000 tokens",
			body:   `{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16,"max_tool_calls":40,"tools":[{"type":"web_search"}]}`,
			input:  "10",
			output: "45",
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(item.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			for meterKey, rate := range map[string]string{billing.MeterInputTokens: item.input, billing.MeterOutputTokens: item.output} {
				if meter := findMeterEstimate(state.Hold.Meters, meterKey); meter == nil || meter.RateUSD != rate {
					t.Fatalf("%s rate must be %s: %#v", meterKey, rate, state.Hold.Meters)
				}
			}
		})
	}
}

func TestOpenAICacheReadCalculateUpstreamCostStaysCoveredByNoCacheHold(t *testing.T) {
	for _, item := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"prompt_cache_key":"tenant-a","max_completion_tokens":16}`,
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","prompt_cache_key":"tenant-a","max_output_tokens":16}`,
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   item.path,
				Body:   []byte(item.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}

			cachedTokens := resolution.InputTokenLimit() / 2
			if cachedTokens == 0 {
				t.Fatal("expected non-zero cached token quantity")
			}
			state.Signals = &StandardSignals{
				Prompt:     resolution.InputTokenLimit(),
				Completion: resolution.OutputTokenLimit(),
				Cached:     cachedTokens,
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if findMeterEstimate(state.FinalMeters, billing.MeterCachedInputTokens) == nil {
				t.Fatalf("expected cached input final meter, got %#v", state.FinalMeters)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold must cover OpenAI cached-read final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
			}
		})
	}
}

func TestMissingCacheWriteUsageDoesNotInventAWritePremium(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens:           {billing.RatePerMillionTokens: "1000000"},
		billing.MeterCachedInputTokens:     {billing.RatePerMillionTokens: "100000"},
		billing.MeterCacheWriteInputTokens: {billing.RatePerMillionTokens: "2000000"},
		billing.MeterOutputTokens:          {billing.RatePerMillionTokens: "3000000"},
	}
	tests := []struct {
		name           string
		provider       schemas.ModelProvider
		prompt         int
		cached         int
		reportedWrite  int
		wantInput      string
		wantCacheWrite string
	}{
		{name: "Azure cacheable miss remains ordinary input", provider: schemas.Azure, prompt: 2048, wantInput: "2048"},
		{name: "Azure partial hit retains uncached input", provider: schemas.Azure, prompt: 2048, cached: 512, wantInput: "1536"},
		{name: "Azure exact report wins", provider: schemas.Azure, prompt: 2048, cached: 512, reportedWrite: 1024, wantInput: "512", wantCacheWrite: "1024"},
		{name: "OpenAI missing write remains ordinary input", provider: schemas.OpenAI, prompt: 2048, wantInput: "2048"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := &State{
				Pair: Pair{
					Resolution: &catalog.ResolvedRequest{
						Provider: tt.provider,
						Deployment: catalog.Deployment{
							Pricing:  pricing,
							Upstream: catalog.Upstream{Model: "gpt-5.6-sol"},
						},
					},
				},
				Signals: &StandardSignals{Prompt: tt.prompt, Cached: tt.cached, CacheWrite: tt.reportedWrite},
			}
			if _, err := calculateBaseUpstreamCost(state, nil); err != nil {
				t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
			}
			if meter := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens); meterQuantity(meter) != tt.wantInput {
				t.Fatalf("input quantity = %q, want %q; meters=%#v", meterQuantity(meter), tt.wantInput, state.FinalMeters)
			}
			if meter := findMeterEstimate(state.FinalMeters, billing.MeterCacheWriteInputTokens); meterQuantity(meter) != tt.wantCacheWrite {
				t.Fatalf("cache-write quantity = %q, want %q; meters=%#v", meterQuantity(meter), tt.wantCacheWrite, state.FinalMeters)
			}
		})
	}
}

func meterQuantity(meter *catalog.MeterEstimate) string {
	if meter == nil {
		return ""
	}
	return meter.Quantity
}

// activeCatalogRecords is every record of a kind in the parts that the active catalog holds,
// which include each part in effect.
func activeCatalogRecords(t *testing.T, kind string) json.RawMessage {
	t.Helper()
	active, ok := catalog.ActiveCatalog()
	if !ok {
		t.Fatal("the active catalog is unavailable")
	}
	root, err := active.Text()
	if err != nil {
		t.Fatalf("read the active catalog: %v", err)
	}
	inEffect, err := catalog.FilesInEffect(root, time.Now())
	if err != nil {
		t.Fatalf("list the active catalog's files: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range inEffect {
		held, ok := catalog.ActiveFile(file.SHA256)
		if !ok {
			t.Fatalf("catalog file %s is unavailable", file.SHA256)
		}
		if files[file.SHA256], err = held.Text(); err != nil {
			t.Fatalf("read catalog file %s: %v", file.SHA256, err)
		}
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(records[kind])
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// freePricing reports whether every rate of a deployment's pricing is zero.
func freePricing(pricing catalog.Pricing) bool {
	for _, rates := range pricing {
		for _, rate := range rates {
			if value, err := strconv.ParseFloat(rate, 64); err != nil || value != 0 {
				return false
			}
		}
	}
	return true
}

func TestEveryActiveCatalogDeploymentHoldCoversEveryTokenCategory(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		Routes map[string]json.RawMessage `json:"routes"`
	}
	type matrixRoute struct {
		Interfaces []string `json:"acceptedInterfaces"`
		ProviderID string   `json:"providerId"`
	}
	deployments := map[string]matrixDeployment{}
	routes := map[string]matrixRoute{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatalf("decode catalog routes: %v", err)
	}
	deploymentIDs := make([]string, 0, len(deployments))
	for id := range deployments {
		deploymentIDs = append(deploymentIDs, id)
	}
	slices.Sort(deploymentIDs)

	for _, deploymentID := range deploymentIDs {
		for _, routeID := range slices.Sorted(maps.Keys(deployments[deploymentID].Routes)) {
			routeSpec := routes[routeID]
			provider := schemas.ModelProvider(routeSpec.ProviderID)
			for _, interfaceName := range routeSpec.Interfaces {
				var (
					path  string
					route catalog.Route
				)
				requestBody := map[string]any{"model": deploymentID}
				switch interfaceName {
				case "chat_completions":
					path = "/v1/chat/completions"
					route = catalog.RouteChat
					requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
					requestBody["max_completion_tokens"] = 16
				case "responses":
					path = "/v1/responses"
					route = catalog.RouteResponses
					requestBody["input"] = "hi"
					requestBody["max_output_tokens"] = 16
				case "messages":
					path = "/v1/messages"
					route = catalog.RouteMessages
					requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
					requestBody["max_tokens"] = 16
				default:
					t.Fatalf("%s: unsupported catalog interface %q", routeID, interfaceName)
				}
				if _, active := testDeploymentForRoute(provider, deploymentID, route); !active {
					continue
				}
				if provider == schemas.Anthropic {
					requestBody["cache_control"] = map[string]any{"type": "ephemeral", "ttl": "1h"}
				}
				if interfaceName == "responses" && (provider == schemas.OpenAI || provider == schemas.Azure) {
					requestBody["prompt_cache_options"] = map[string]any{"ttl": "12h"}
				}
				body, err := json.Marshal(requestBody)
				if err != nil {
					t.Fatal(err)
				}
				resolution, err := catalog.ResolveRequest(catalog.RequestInput{
					Method: "POST",
					Path:   path,
					Body:   body,
				})
				if err != nil {
					t.Fatalf("%s/%s: resolve request: %v", deploymentID, interfaceName, err)
				}
				state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
				if err := state.Adapter.ValidateRequest(state); err != nil {
					t.Fatalf("%s/%s: validate request: %v", deploymentID, interfaceName, err)
				}
				if err := state.Adapter.SanitizeRequest(state); err != nil {
					t.Fatalf("%s/%s: sanitize request: %v", deploymentID, interfaceName, err)
				}
				if err := state.Adapter.EstimateHold(state); err != nil {
					t.Fatalf("%s/%s: estimate hold: %v", deploymentID, interfaceName, err)
				}
				// A deployment that a dated period makes free, such as during a launch offer, holds and
				// charges nothing.
				free := freePricing(resolution.Deployment.Pricing)
				if state.Hold.EstimatedUpstreamCostUSD == "" || state.Hold.EstimatedUpstreamCostUSD == billing.ZeroChargeUSD && !free {
					t.Fatalf("%s/%s: token hold is empty", deploymentID, interfaceName)
				}

				inputTokens := resolution.InputTokenLimit()
				outputTokens := resolution.HeldOutputTokens()
				// Token limits reserve every token that the hold prices, which includes what hosted
				// tools and search models read.
				if held := heldTokens(state.Hold.Meters); state.Hold.ReservedTokens != held || held.Input < int64(inputTokens) || held.Output < int64(outputTokens) {
					t.Fatalf("%s/%s: reserved tokens = %+v, hold prices %+v, want at least %d input and %d output", deploymentID, interfaceName, state.Hold.ReservedTokens, held, inputTokens, outputTokens)
				}
				scenarios := []struct {
					name    string
					meter   string
					signals *StandardSignals
				}{
					{
						name:  "uncached",
						meter: billing.MeterInputTokens,
						signals: &StandardSignals{
							Prompt:     inputTokens,
							Completion: outputTokens,
							Reasoning:  outputTokens,
						},
					},
				}
				if len(resolution.Deployment.Pricing[billing.MeterCachedInputTokens]) > 0 {
					scenarios = append(scenarios, struct {
						name    string
						meter   string
						signals *StandardSignals
					}{
						name:  "cache-read",
						meter: billing.MeterCachedInputTokens,
						signals: &StandardSignals{
							Prompt:     inputTokens,
							Cached:     inputTokens,
							Completion: outputTokens,
						},
					})
				}
				if len(resolution.Deployment.Pricing[billing.MeterCacheWriteInputTokens]) > 0 {
					scenarios = append(scenarios, struct {
						name    string
						meter   string
						signals *StandardSignals
					}{
						name:  "cache-write",
						meter: billing.MeterCacheWriteInputTokens,
						signals: &StandardSignals{
							Prompt:     inputTokens,
							CacheWrite: inputTokens,
							Completion: outputTokens,
						},
					})
				}
				if provider == schemas.Anthropic {
					scenarios = append(
						scenarios,
						struct {
							name    string
							meter   string
							signals *StandardSignals
						}{
							name:  "cache-write-5m",
							meter: billing.MeterCacheWrite5mInputTokens,
							signals: &StandardSignals{
								Prompt:       inputTokens,
								CacheWrite5m: inputTokens,
								Completion:   outputTokens,
							},
						},
						struct {
							name    string
							meter   string
							signals *StandardSignals
						}{
							name:  "cache-write-1h",
							meter: billing.MeterCacheWrite1hInputTokens,
							signals: &StandardSignals{
								Prompt:       inputTokens,
								CacheWrite1h: inputTokens,
								Completion:   outputTokens,
							},
						},
					)
				}
				// Only the Responses body above asks for the 12-hour lifetime.
				if resolution.WritesLongPromptCache() && interfaceName == "responses" {
					scenarios = append(scenarios, struct {
						name    string
						meter   string
						signals *StandardSignals
					}{
						name:  "cache-write-12h",
						meter: billing.MeterCacheWrite12hInputTokens,
						signals: &StandardSignals{
							Prompt:        inputTokens,
							CacheWrite12h: inputTokens,
							Completion:    outputTokens,
						},
					})
				}
				for _, scenario := range scenarios {
					t.Run(deploymentID+"/"+interfaceName+"/"+scenario.name, func(t *testing.T) {
						state.Signals = scenario.signals
						if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
							t.Fatalf("calculate final price: %v", err)
						}
						if state.UpstreamCostUSD == billing.ZeroChargeUSD && !free {
							t.Fatalf("final token price is zero: meters=%#v", state.FinalMeters)
						}
						if findMeterEstimate(state.FinalMeters, scenario.meter) == nil {
							t.Fatalf("final price omitted %s: %#v", scenario.meter, state.FinalMeters)
						}
						if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
							t.Fatalf(
								"hold does not cover final price: hold=%s final=%s holdMeters=%#v finalMeters=%#v",
								state.Hold.EstimatedUpstreamCostUSD,
								state.UpstreamCostUSD,
								state.Hold.Meters,
								state.FinalMeters,
							)
						}
					})
				}
			}
		}
	}
}

func TestEveryActiveCatalogDeploymentPricesEveryTokenMeterExactly(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		Pricing catalog.Pricing `json:"pricing"`
	}
	deployments := map[string]matrixDeployment{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}

	tokenMeters := []string{
		billing.MeterInputTokens,
		billing.MeterCachedInputTokens,
		billing.MeterCacheWriteInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
		billing.MeterCacheWrite12hInputTokens,
		billing.MeterOutputTokens,
		billing.MeterReasoningTokens,
	}
	deploymentIDs := make([]string, 0, len(deployments))
	for deploymentID := range deployments {
		deploymentIDs = append(deploymentIDs, deploymentID)
	}
	slices.Sort(deploymentIDs)

	priced := 0
	for _, deploymentID := range deploymentIDs {
		deploymentPricing := deployments[deploymentID].Pricing
		pricing := effectivePricingForDeployment(catalog.Deployment{Pricing: deploymentPricing})
		for _, meterKey := range tokenMeters {
			rates := pricing[meterKey]
			if len(rates) == 0 {
				continue
			}
			modes := []struct {
				name          string
				promptContext int
				rateKey       string
			}{
				{name: "standard", promptContext: 1, rateKey: billing.RatePerMillionTokens},
			}
			for rateKey := range rates {
				if cutoff, ok := billing.ContextCutoff(rateKey); ok {
					modes = append(modes, struct {
						name          string
						promptContext int
						rateKey       string
					}{
						name:          rateKey,
						promptContext: cutoff + 1,
						rateKey:       rateKey,
					})
				}
			}

			for _, mode := range modes {
				priced++
				t.Run(deploymentID+"/"+meterKey+"/"+mode.name, func(t *testing.T) {
					quantity := 1
					signals := &StandardSignals{}
					switch meterKey {
					case billing.MeterInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
					case billing.MeterCachedInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
						signals.Cached = quantity
					case billing.MeterCacheWriteInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
						signals.CacheWrite = quantity
					case billing.MeterCacheWrite5mInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
						signals.CacheWrite5m = quantity
					case billing.MeterCacheWrite1hInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
						signals.CacheWrite1h = quantity
					case billing.MeterCacheWrite12hInputTokens:
						quantity = mode.promptContext
						signals.Prompt = quantity
						signals.CacheWrite12h = quantity
					case billing.MeterOutputTokens:
						signals.Prompt = mode.promptContext
						signals.Completion = quantity
					case billing.MeterReasoningTokens:
						signals.Prompt = mode.promptContext
						signals.Completion = quantity
						signals.Reasoning = quantity
					default:
						t.Fatalf("unhandled token meter %s", meterKey)
					}

					state := &State{
						Pair: Pair{
							Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: deploymentPricing}},
						},
						Signals: signals,
					}
					if _, err := calculateBaseUpstreamCost(state, nil); err != nil {
						t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
					}
					meter := findMeterEstimate(state.FinalMeters, meterKey)
					if meter == nil {
						t.Fatalf("final price omitted %s: %#v", meterKey, state.FinalMeters)
					}
					rateKey := mode.rateKey
					rate, priced := billing.ParseRate(rates[rateKey])
					if !priced {
						t.Fatalf("effective pricing omitted %s/%s", meterKey, rateKey)
					}
					wantAmount, err := calculatedMeterAmount(rateKey, big.NewInt(int64(quantity)), rate)
					if err != nil {
						t.Fatalf("calculate expected meter amount: %v", err)
					}
					if meter.Quantity != strconv.Itoa(quantity) ||
						meter.RateKey != rateKey ||
						meter.RateUSD != rate.String() ||
						meter.AmountUSD != wantAmount.String() {
						t.Fatalf(
							"%s meter = %#v, want quantity=%d rate=%s/%s amount=%s",
							meterKey,
							meter,
							quantity,
							rateKey,
							rate,
							wantAmount,
						)
					}
				})
			}
		}
	}
	if priced == 0 {
		t.Fatal("catalog prices no token meter")
	}
}

func TestCalculateUpstreamCostUsesSelectedDeploymentForUnknownActualTier(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"service_tier":"auto","max_completion_tokens":16}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	actualTier := schemas.BifrostServiceTier("unexpected_vendor_tier")
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	observeActualExecution(state, &actualTier, nil)
	state.Signals = &StandardSignals{Prompt: 1000}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "0.005" {
		t.Fatalf("expected selected default deployment pricing for unknown actual tier, got %s", state.UpstreamCostUSD)
	}
}

func TestProviderExecutionMetadataCannotRetargetUnauthorizedDeployment(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		body        string
		actualTier  string
		actualModel string
	}{
		{
			name:       "OpenAI Flex cannot become Fast",
			path:       "/v1/chat/completions",
			body:       `{"model":"openai-gpt-5.5-2026-04-23-flex","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`,
			actualTier: catalog.TierFast,
		},
		{
			name:       "Azure Standard cannot become Fast",
			path:       "/v1/chat/completions",
			body:       `{"model":"azure-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`,
			actualTier: catalog.TierFast,
		},
		{
			name:       "Anthropic Standard cannot become Fast",
			path:       "/v1/chat/completions",
			body:       `{"model":"anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`,
			actualTier: catalog.TierFast,
		},
		{
			name:        "reported fallback model is diagnostic only",
			path:        "/v1/chat/completions",
			body:        `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`,
			actualModel: "gpt-5-nano-2025-08-07",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			state.ActualTier = tc.actualTier
			state.ActualModel = tc.actualModel
			actual := ExecutionDeployment(state)
			if actual.ID != resolution.Deployment.ID {
				t.Fatalf("execution metadata retargeted deployment from %q to %q", resolution.Deployment.ID, actual.ID)
			}
		})
	}
}

func TestClaudeRefusalBillingFollowsCategory(t *testing.T) {
	// Chat Completions reports a Claude refusal as content_filter, and Responses keeps refusal.
	refusal, contentFilter := "refusal", "content_filter"
	stop := "stop"
	category := func(value string) *schemas.ResponsesStopDetails {
		return &schemas.ResponsesStopDetails{Type: "refusal", Category: &value}
	}
	chat := func(reason *string, details *schemas.ResponsesStopDetails) *schemas.BifrostResponse {
		return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
			Choices:     []schemas.BifrostResponseChoice{{FinishReason: reason}},
			StopDetails: details,
		}}
	}
	pricing := catalog.Pricing{
		billing.MeterInputTokens:  {billing.RatePerMillionTokens: "1000000"},
		billing.MeterOutputTokens: {billing.RatePerMillionTokens: "1000000"},
	}
	tests := []struct {
		name          string
		response      *schemas.BifrostResponse
		outputEmitted bool
		wantCost      string
	}{
		{name: "refusal before output without a category", response: chat(&contentFilter, nil), wantCost: billing.ZeroChargeUSD},
		{name: "cyber refusal before output", response: chat(&contentFilter, category("cyber")), wantCost: billing.ZeroChargeUSD},
		{name: "bio refusal before output", response: chat(&contentFilter, category("bio")), wantCost: "13"},
		{
			name: "responses general harms refusal before output",
			response: &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
				StopReason: &refusal, StopDetails: category("general_harms"),
			}},
			wantCost: billing.ZeroChargeUSD,
		},
		{
			name: "streamed responses reasoning extraction refusal before output",
			response: &schemas.BifrostResponse{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Response: &schemas.BifrostResponsesResponse{StopReason: &refusal, StopDetails: category("reasoning_extraction")},
			}},
			wantCost: "13",
		},
		{
			name:          "refusal after provider output reaches a disconnected caller",
			response:      chat(&contentFilter, category("cyber")),
			outputEmitted: true,
			wantCost:      "13",
		},
		{name: "ordinary empty terminal still uses reported usage", response: chat(&stop, nil), wantCost: "13"},
	}

	for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Azure} {
		for _, tt := range tests {
			t.Run(string(provider)+"/"+tt.name, func(t *testing.T) {
				state := &State{
					Pair: Pair{
						Resolution: &catalog.ResolvedRequest{
							Provider:   provider,
							Deployment: catalog.Deployment{ModelID: "claude-fable-5-1", Pricing: pricing},
						},
					},
					Signals:               &StandardSignals{Prompt: 10, Completion: 3},
					Response:              tt.response,
					providerOutputEmitted: tt.outputEmitted,
				}
				if err := AdapterFor(provider).CalculateUpstreamCost(state); err != nil {
					t.Fatalf("CalculateUpstreamCost returned error: %v", err)
				}
				if state.UpstreamCostUSD != tt.wantCost {
					t.Fatalf("cost = %s, want %s; meters=%#v", state.UpstreamCostUSD, tt.wantCost, state.FinalMeters)
				}
				if tt.wantCost == billing.ZeroChargeUSD && len(state.FinalMeters) != 0 {
					t.Fatalf("informational refusal usage produced priced meters: %#v", state.FinalMeters)
				}
			})
		}
	}
}

func TestAnthropicMappedServiceTierHoldCoversFinalUsage(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		body       string
		actualTier string
	}{
		{
			name:       "responses default sent as standard only returns standard",
			path:       "/v1/responses",
			body:       `{"model":"anthropic-claude-sonnet-4-6","input":"hi","service_tier":"default","max_output_tokens":16}`,
			actualTier: catalog.TierStandard,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tt.path,
				Body:   []byte(tt.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			if state.Hold.ProductKey != resolution.Deployment.ID {
				t.Fatalf("hold product should be selected standard deployment %q, got %#v", resolution.Deployment.ID, state.Hold)
			}
			state.ActualTier = tt.actualTier
			state.Signals = &StandardSignals{
				Prompt:     resolution.InputTokenLimit(),
				Completion: resolution.OutputTokenLimit(),
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("Anthropic mapped service-tier hold must cover final: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
			}
		})
	}
}

func TestFinalizeStateLogsPricingMeters(t *testing.T) {
	authorizer := &fakeBillingAuthorizer{}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Route:    catalog.RouteChat,
				Provider: schemas.OpenAI,
				Model:    "gpt-5",
				Deployment: catalog.Deployment{
					ID:      "gpt-5-standard",
					ModelID: "gpt-5-2026-01-01",
					RouteID: "openai-chat-completions",
					Pricing: catalog.Pricing{
						billing.MeterInputTokens:  {billing.RatePerMillionTokens: "1000000"},
						billing.MeterOutputTokens: {billing.RatePerMillionTokens: "2000000"},
					},
				},
			},
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: mustMoney("3000"),
				CreatedAt:               time.Now().UTC(),
				KeyID:                   "key",
				OrganizationID:          "org",
				ProviderKey:             "openai",
				ProductKey:              "gpt-5",
				RequestID:               "request",
				UserID:                  "user",
			},
			Hold: HoldEstimate{
				EstimatedUpstreamCostUSD: "3000",
				Meters: []catalog.MeterEstimate{
					{
						MeterKey:     billing.MeterInputTokens,
						RateKey:      billing.RatePerMillionTokens,
						RateUSD:      "1000000",
						Quantity:     "1000",
						AmountUSD:    "1000",
						HoldRequired: true,
					},
					{
						MeterKey:     billing.MeterOutputTokens,
						RateKey:      billing.RatePerMillionTokens,
						RateUSD:      "2000000",
						Quantity:     "1000",
						AmountUSD:    "2000",
						HoldRequired: true,
					},
				},
			},
		},
		RequestType:     string(schemas.ChatCompletionRequest),
		GatewayVersion:  "v1.5.13",
		StartedAt:       time.Now().UTC(),
		UpstreamCostUSD: "1000",
		FinalMeters: []catalog.MeterEstimate{{
			MeterKey:     billing.MeterInputTokens,
			RateKey:      billing.RatePerMillionTokens,
			RateUSD:      "1000000",
			Quantity:     "1000",
			AmountUSD:    "1000",
			HoldRequired: false,
		}},
		Signals: &StandardSignals{Prompt: 1000, Cached: 100},
	}
	state.beginProviderAttempt(time.Now().UTC())

	FinalizeState(context.Background(), authorizer, state)

	if len(authorizer.finalEvents) != 1 {
		t.Fatalf("expected one final event, got %d", len(authorizer.finalEvents))
	}
	event := authorizer.finalEvents[0]
	inputPricing := event.Usage.Meters[billing.MeterInputTokens]
	if inputPricing.Quantity != "1000" {
		t.Fatalf("unexpected final pricing %#v", event.Usage.Meters)
	}
	if _, ok := event.Usage.Meters[billing.MeterOutputTokens]; ok {
		t.Fatalf("telemetry must not log hold-only meters: %#v", event.Usage.Meters)
	}
	if event.Usage.UpstreamCostUSD != "1000" || event.Usage.BilledCostUSD != "1000" {
		t.Fatalf("managed costs must match final meter sum, got upstream=%s billed=%s", event.Usage.UpstreamCostUSD, event.Usage.BilledCostUSD)
	}
	if event.GatewayVersion != "v1.5.13" {
		t.Fatalf("gateway version = %q", event.GatewayVersion)
	}
}

func TestTokenSettlementCountsCacheAndReasoningOnceAndKeepsUnknownUsageDistinct(t *testing.T) {
	for _, item := range []struct {
		name       string
		dispatched bool
		signals    *StandardSignals
		want       string
	}{
		{name: "all partitions", dispatched: true, signals: &StandardSignals{Prompt: 600, Completion: 90, inputKnown: true, outputKnown: true, Reasoning: 30, Cached: 100, CacheWrite5m: 200, CacheWrite1h: 300}, want: "690"},
		{name: "unknown provider usage", dispatched: true},
		{name: "before dispatch"},
	} {
		t.Run(item.name, func(t *testing.T) {
			now := time.Now().UTC()
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("1"), RequestID: "request"},
				},
				UpstreamCostUSD: "0",
				StartedAt:       now,
				Signals:         item.signals,
				RequestType:     string(schemas.ChatCompletionRequest),
			}
			if item.dispatched {
				state.beginProviderAttempt(now)
			}
			event := PrepareFinalState(state)
			if event == nil {
				t.Fatal("missing final event")
			}
			if got := event.Usage.Meters[billing.MeterTotalTokens].Quantity; got != item.want {
				t.Fatalf("total token meter = %q, want %q", got, item.want)
			}
			if (len(event.ProviderAttempts) != 0) != item.dispatched {
				t.Fatal("provider attempt is required to distinguish unknown usage from no dispatch")
			}
			state.Signals = &StandardSignals{Prompt: 1}
			if PrepareFinalState(state) != event {
				t.Fatal("final token settlement changed on retry")
			}
		})
	}
}

func TestFinalizationDistinguishesPostHoldSetupFailureFromProviderFailure(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		t.Run(fmt.Sprintf("dispatched=%t", dispatched), func(t *testing.T) {
			now := time.Now().UTC()
			status := 503
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{
						AuthorizedBilledCostUSD: mustMoney("0"), RequestID: "request",
					},
				},
				UpstreamCostUSD: billing.ZeroChargeUSD,
				RequestType:     string(schemas.ChatCompletionRequest),
				BifrostError:    &schemas.BifrostError{StatusCode: &status, Error: &schemas.ErrorField{Message: "unavailable"}},
				StartedAt:       now.Add(-time.Second),
			}
			if dispatched {
				state.beginProviderAttempt(now.Add(-time.Millisecond))
			} else {
				state.ProcessingError, state.BifrostError = state.BifrostError, nil
			}
			authorizer := &fakeBillingAuthorizer{}
			FinalizeState(context.Background(), authorizer, state)
			FinalizeState(context.Background(), authorizer, state)
			if len(authorizer.finalEvents) != 1 {
				t.Fatalf("expected one final event, got %d", len(authorizer.finalEvents))
			}
			event := authorizer.finalEvents[0]
			if (event.GatewayError == nil) != dispatched || event.Usage.UpstreamCostUSD != "0" || event.Usage.BilledCostUSD != "0" {
				t.Fatalf("failure classification/cost = %#v", event)
			}
			if dispatched {
				if event.GatewayError != nil {
					t.Fatal("provider failure became a Stogas error")
				}
				if len(event.ProviderAttempts) != 1 || event.ProviderAttempts[0].StatusCode == nil || *event.ProviderAttempts[0].StatusCode != 503 {
					t.Fatalf("missing provider failure: %#v", event.ProviderAttempts)
				}
			} else if event.GatewayError == nil || event.GatewayError.Code != "gateway_unavailable" || event.GatewayError.Status != 503 || len(event.ProviderAttempts) != 0 {
				t.Fatalf("fabricated provider attempt: %#v", event.ProviderAttempts)
			}
		})
	}
}

func TestProcessingFailurePreservesCompletedAndUnknownProviderOutcomes(t *testing.T) {
	for _, item := range []struct {
		name          string
		requestType   schemas.RequestType
		completed     bool
		providerError bool
		want          string
	}{
		{name: "buffered success", requestType: schemas.ChatCompletionRequest, want: "success"},
		{name: "incomplete chat stream", requestType: schemas.ChatCompletionStreamRequest, want: "unknown"},
		{name: "completed chat without usage", requestType: schemas.ChatCompletionStreamRequest, completed: true, want: "success"},
		{name: "incomplete Responses stream", requestType: schemas.ResponsesStreamRequest, want: "unknown"},
		{name: "completed Responses without usage", requestType: schemas.ResponsesStreamRequest, completed: true, want: "success"},
		{name: "provider also failed", requestType: schemas.ChatCompletionRequest, providerError: true, want: "rate_limited"},
	} {
		t.Run(item.name, func(t *testing.T) {
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("0")},
				},
				UpstreamCostUSD: "0",
				RequestType:     string(item.requestType),
				StartedAt:       time.Now().Add(-time.Second),
				ProcessingError: &schemas.BifrostError{StatusCode: schemas.Ptr(500), Error: &schemas.ErrorField{Code: schemas.Ptr("response_encoding_failed")}},
				Response:        &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "response"}},
			}
			state.beginProviderAttempt(time.Now().Add(-time.Millisecond))
			state.chatStreamFinished = item.completed && item.requestType == schemas.ChatCompletionStreamRequest
			state.responsesStreamEnded = item.completed && item.requestType == schemas.ResponsesStreamRequest
			wantCode := 200
			if item.providerError {
				wantCode = 429
				state.BifrostError = &schemas.BifrostError{StatusCode: schemas.Ptr(wantCode)}
			}
			event := PrepareFinalState(state)
			if event == nil || event.GatewayError == nil || len(event.ProviderAttempts) != 1 || event.ProviderAttempts[0].Status != item.want {
				t.Fatalf("wrong independent outcomes: %#v", event)
			}
			if event.GatewayError == nil || event.GatewayError.Code != "response_encoding_failed" || event.GatewayError.Status != 500 {
				t.Fatalf("lost Stogas error: %#v", event)
			}
			code := event.ProviderAttempts[0].StatusCode
			if item.want == "unknown" {
				if code != nil {
					t.Fatalf("invented provider HTTP code: %d", *code)
				}
			} else if code == nil || *code != wantCode {
				t.Fatalf("wrong provider HTTP code: %v", code)
			}
		})
	}
}

func TestUnaryProviderLatencyDoesNotFabricateTTFT(t *testing.T) {
	now := time.Now().UTC()
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: mustMoney("0"),
				RequestID:               "request",
			},
		},
		UpstreamCostUSD: billing.ZeroChargeUSD,
		RequestType:     string(schemas.ChatCompletionRequest),
		Response: &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
			ExtraFields: schemas.BifrostResponseExtraFields{Latency: 81},
		}},
		ProviderCompletedAt: now.Add(-9 * time.Millisecond),
		StartedAt:           now.Add(-100 * time.Millisecond),
	}
	state.beginProviderAttempt(now.Add(-90 * time.Millisecond))
	authorizer := &fakeBillingAuthorizer{}
	FinalizeState(context.Background(), authorizer, state)

	if len(authorizer.finalEvents) != 1 {
		t.Fatalf("expected one final event, got %d", len(authorizer.finalEvents))
	}
	event := authorizer.finalEvents[0]
	attempt := event.ProviderAttempts[0]
	if attempt.LatencyMS != 81 {
		t.Fatalf("expected provider total latency 81, got %#v", attempt)
	}
	if event.Performance.TTFTMS != nil {
		t.Fatalf("buffered requests must not report TTFT, got %#v", event.Performance.TTFTMS)
	}
}

func TestTTFTUsesRequestClockAndRemainsFirstObservation(t *testing.T) {
	state := &State{
		StartedAt: time.Now().UTC().Add(-30 * time.Millisecond),
	}
	state.observeTTFT()
	if state.TTFTMS == nil || *state.TTFTMS < 25 || *state.TTFTMS > 100 {
		t.Fatalf("expected the gateway request clock, got %#v", state.TTFTMS)
	}
	first := *state.TTFTMS
	state.StartedAt = time.Now().UTC().Add(-time.Second)
	state.observeTTFT()
	if *state.TTFTMS != first {
		t.Fatalf("the first generated token must remain authoritative, got %#v", state.TTFTMS)
	}
}

func TestTTFTIgnoresProtocolMetadata(t *testing.T) {
	state := &State{StartedAt: time.Now().UTC().Add(-20 * time.Millisecond)}
	finishReason := "stop"
	state.ObserveChatStreamOutput(&schemas.BifrostChatResponse{
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: &finishReason,
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Role: stringPointer("assistant")},
			},
		}},
	})
	for _, eventType := range []schemas.ResponsesStreamResponseType{
		schemas.ResponsesStreamResponseTypePing,
		schemas.ResponsesStreamResponseTypeCreated,
		schemas.ResponsesStreamResponseTypeInProgress,
		schemas.ResponsesStreamResponseTypeCompleted,
		schemas.ResponsesStreamResponseTypeFailed,
		schemas.ResponsesStreamResponseTypeIncomplete,
		schemas.ResponsesStreamResponseTypeError,
	} {
		state.ObserveResponsesStreamOutput(&schemas.BifrostResponsesStreamResponse{Type: eventType})
	}
	if state.TTFTMS != nil || state.ProviderOutputObserved {
		t.Fatalf("protocol and terminal metadata must not count as provider output: %#v", state)
	}

	text := "hello"
	state.ObserveResponsesStreamOutput(&schemas.BifrostResponsesStreamResponse{
		Delta: &text,
		Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
	})
	if state.TTFTMS == nil || *state.TTFTMS < 15 {
		t.Fatalf("output delta did not record TTFT: %#v", state.TTFTMS)
	}
}

func TestTTFTIsNarrowerThanProviderOutputObservation(t *testing.T) {
	annotationURL := "https://example.com/source"
	text := "answer"
	state := &State{StartedAt: time.Now().UTC().Add(-20 * time.Millisecond)}
	state.ObserveChatStreamOutput(&schemas.BifrostChatResponse{
		Choices: []schemas.BifrostResponseChoice{{
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
				Annotations: []schemas.ChatAssistantMessageAnnotation{{
					URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: &annotationURL},
				}},
			}},
		}},
	})
	if !state.ProviderOutputObserved || state.TTFTMS != nil {
		t.Fatalf("citation output must not start TTFT: %#v", state)
	}
	state.ObserveChatStreamOutput(&schemas.BifrostChatResponse{
		Choices: []schemas.BifrostResponseChoice{{
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &text}},
		}},
	})
	if state.TTFTMS == nil {
		t.Fatal("generated text did not start TTFT")
	}
}

// The action of a hosted tool's call starts TTFT with what the model wrote, such as a search's
// query. The kind of the action, the results of a search and the server that the request named
// are output that the model did not write.
func TestTTFTStartsAtWhatTheModelWroteInAToolAction(t *testing.T) {
	item := func(kind schemas.ResponsesMessageType, action schemas.ResponsesToolMessageActionStruct) *schemas.BifrostResponsesStreamResponse {
		return &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
			Item: &schemas.ResponsesMessage{Type: &kind, ResponsesToolMessage: &schemas.ResponsesToolMessage{Action: &action}},
		}
	}
	search := func(action schemas.ResponsesWebSearchToolCallAction) *schemas.BifrostResponsesStreamResponse {
		return item(schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesToolMessageActionStruct{ResponsesWebSearchToolCallAction: &action})
	}
	approval := func(action schemas.ResponsesMCPApprovalRequestAction) *schemas.BifrostResponsesStreamResponse {
		return item(schemas.ResponsesMessageTypeMCPApprovalRequest, schemas.ResponsesToolMessageActionStruct{ResponsesMCPApprovalRequestAction: &action})
	}
	for name, test := range map[string]struct {
		event *schemas.BifrostResponsesStreamResponse
		token bool
	}{
		"a search without a query": {event: search(schemas.ResponsesWebSearchToolCallAction{Type: "search"})},
		"the sources of a search": {event: search(schemas.ResponsesWebSearchToolCallAction{
			Type: "search", Sources: []schemas.ResponsesWebSearchToolCallActionSearchSource{{Type: "url", URL: "https://example.com"}},
		})},
		"a search's query":          {event: search(schemas.ResponsesWebSearchToolCallAction{Type: "search", Query: schemas.Ptr("weather")}), token: true},
		"a page to open":            {event: search(schemas.ResponsesWebSearchToolCallAction{Type: "open_page", URL: schemas.Ptr("https://example.com")}), token: true},
		"the server of an MCP tool": {event: approval(schemas.ResponsesMCPApprovalRequestAction{ID: "mcpr_1", Type: "mcp_approval_request", ServerLabel: "docs"})},
		"the MCP tool to approve":   {event: approval(schemas.ResponsesMCPApprovalRequestAction{ServerLabel: "docs", Name: "search"}), token: true},
	} {
		state := &State{StartedAt: time.Now().UTC().Add(-20 * time.Millisecond)}
		state.ObserveResponsesStreamOutput(test.event)
		if !state.ProviderOutputObserved || (state.TTFTMS != nil) != test.token {
			t.Errorf("%s: observed %v, TTFT %v, want TTFT %v", name, state.ProviderOutputObserved, state.TTFTMS != nil, test.token)
		}
	}
}

func TestTTFTRejectsFutureClockAndSaturates(t *testing.T) {
	future := &State{StartedAt: time.Now().UTC().Add(time.Second)}
	future.observeTTFT()
	if future.TTFTMS != nil {
		t.Fatalf("future request clock produced TTFT: %#v", future.TTFTMS)
	}

	maximum := uint64(^uint32(0))
	saturated := &State{StartedAt: time.Now().UTC().Add(-time.Duration(maximum+1_000) * time.Millisecond)}
	saturated.observeTTFT()
	if saturated.TTFTMS == nil || *saturated.TTFTMS != ^uint32(0) {
		t.Fatalf("TTFT did not saturate: %#v", saturated.TTFTMS)
	}
}

func TestChatOutputObservationRequiresUsablePayload(t *testing.T) {
	text := "hello"
	arguments := `{"city":"Paris"}`
	refusal := "I cannot help with that"
	summary := "I should use the weather tool"
	encrypted := "encrypted"
	signature := "signature"
	toolID := "call_1"
	toolName := "lookup"
	annotationURL := "https://example.com"
	streamResponse := func(delta *schemas.ChatStreamResponseChoiceDelta) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: delta},
		}}}
	}
	tests := []struct {
		name       string
		response   *schemas.BifrostChatResponse
		wantOutput bool
		wantToken  bool
	}{
		{name: "role only", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant")})},
		{name: "empty audio", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Audio: &schemas.ChatAudioMessageAudio{}})},
		{name: "empty reasoning detail", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeText}}})},
		{name: "placeholder tool call", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{}}})},
		{name: "signature only", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeEncrypted, Signature: &signature}}})},
		{name: "text", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Content: &text}), wantOutput: true, wantToken: true},
		{name: "refusal", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Refusal: &refusal}), wantOutput: true, wantToken: true},
		{name: "audio data", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Audio: &schemas.ChatAudioMessageAudio{Data: "base64-audio"}}), wantOutput: true, wantToken: true},
		{name: "audio transcript", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Audio: &schemas.ChatAudioMessageAudio{Transcript: text}}), wantOutput: true, wantToken: true},
		{name: "reasoning summary", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: &summary}}}), wantOutput: true, wantToken: true},
		{name: "reasoning text", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Reasoning: &text}), wantOutput: true, wantToken: true},
		{name: "encrypted reasoning", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: &encrypted}}}), wantOutput: true},
		{name: "tool ID", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{ID: &toolID}}}), wantOutput: true},
		{name: "tool name", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{Function: schemas.ChatAssistantMessageToolCallFunction{Name: &toolName}}}}), wantOutput: true, wantToken: true},
		{name: "tool arguments", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: arguments}}}}), wantOutput: true, wantToken: true},
		{name: "citation", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Annotations: []schemas.ChatAssistantMessageAnnotation{{URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: &annotationURL}}}}), wantOutput: true},
		{name: "empty image", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Images: []schemas.ChatAssistantMessageImage{{Type: "image_url"}}})},
		{name: "image", response: streamResponse(&schemas.ChatStreamResponseChoiceDelta{Images: []schemas.ChatAssistantMessageImage{{Type: "image_url", ImageURL: schemas.ChatInputImage{URL: "data:image/png;base64,iVBORw0KGgo="}}}}), wantOutput: true, wantToken: true},
		{
			name: "complete response choice",
			response: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
					Role:    schemas.ChatMessageRoleAssistant,
					Content: &schemas.ChatMessageContent{ContentStr: &text},
				}},
			}}},
			wantOutput: true,
			wantToken:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := chatResponseHasOutput(tt.response); got != tt.wantOutput {
				t.Fatalf("chatResponseHasOutput() = %v, want %v", got, tt.wantOutput)
			}
			if got := chatResponseHasToken(tt.response); got != tt.wantToken {
				t.Fatalf("chatResponseHasToken() = %v, want %v", got, tt.wantToken)
			}
		})
	}
}

func TestProviderOutputEmissionIsIndependentOfCallerDelivery(t *testing.T) {
	signature := "signed-thinking"
	streamSignature := &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
			ReasoningDetails: []schemas.ChatReasoningDetails{{Signature: &signature}},
		}},
	}}}
	if chatResponseHasOutput(streamSignature) {
		t.Fatal("a signature alone is not usable caller output")
	}
	if !chatResponseHasProviderOutput(streamSignature) {
		t.Fatal("a signature proves that the provider emitted generated reasoning")
	}
	state := &State{StartedAt: time.Now()}
	state.observeChatProviderOutputEmitted(streamSignature)
	if state.FirstOutputAt.Before(state.StartedAt) || state.FirstOutputAt.After(time.Now()) {
		t.Fatal("provider output did not record its arrival time")
	}
	if state.ProviderOutputObserved || state.TTFTMS != nil {
		t.Fatal("provider arrival fabricated downstream acceptance or a first token")
	}
	firstOutput := state.FirstOutputAt
	state.observeChatProviderOutputEmitted(streamSignature)
	if !state.FirstOutputAt.Equal(firstOutput) {
		t.Fatal("later provider output replaced the first arrival")
	}

	text := "generated"
	buffered := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
			Role:    schemas.ChatMessageRoleAssistant,
			Content: &schemas.ChatMessageContent{ContentStr: &text},
		}},
	}}}}
	if !providerResponseHasOutput(buffered) {
		t.Fatal("buffered assistant text was not recognized as provider output")
	}

	terminalOnly := &schemas.BifrostResponse{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeCompleted,
	}}
	if providerResponseHasOutput(terminalOnly) {
		t.Fatal("terminal protocol metadata was mistaken for provider output")
	}
}

func TestResponsesOutputObservationRequiresUsablePayload(t *testing.T) {
	text := "hello"
	empty := ""
	encrypted := "encrypted"
	toolOutput := `{"temperature":21}`
	toolType := schemas.ResponsesMessageTypeFunctionCall
	messageType := schemas.ResponsesMessageTypeMessage
	emptyToolType := schemas.ResponsesMessageTypeComputerCall
	messageWithText := func() *schemas.ResponsesMessage {
		return &schemas.ResponsesMessage{
			Type:    &messageType,
			Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant),
			Content: &schemas.ResponsesMessageContent{ContentStr: &text},
		}
	}
	tests := []struct {
		name       string
		response   *schemas.BifrostResponsesStreamResponse
		wantOutput bool
		wantToken  bool
	}{
		{
			name:     "unknown event",
			response: &schemas.BifrostResponsesStreamResponse{Type: "response.future_metadata"},
		},
		{
			name:     "empty text delta",
			response: &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: &empty},
		},
		{
			name: "role-only item",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{Type: &messageType, Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant)},
			},
		},
		{
			name: "empty tool action",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{
					Type: &emptyToolType,
					ResponsesToolMessage: &schemas.ResponsesToolMessage{
						Action: &schemas.ResponsesToolMessageActionStruct{},
					},
				},
			},
		},
		{
			name: "empty computer output",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{ResponsesToolMessage: &schemas.ResponsesToolMessage{
					Output: &schemas.ResponsesToolMessageOutputStruct{
						ResponsesComputerToolCallOutput: &schemas.ResponsesComputerToolCallOutputData{},
					},
				}},
			},
		},
		{
			name:     "terminal metadata with empty response",
			response: &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: &schemas.BifrostResponsesResponse{}},
		},
		{
			name:       "text delta",
			response:   &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: &text},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name:       "text done without delta",
			response:   &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, Text: &text},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "completed function call",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{
					Type: &toolType,
					ResponsesToolMessage: &schemas.ResponsesToolMessage{
						Name: schemas.Ptr("lookup"), Arguments: schemas.Ptr(`{}`),
					},
				},
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "function call in added item",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
				Item: &schemas.ResponsesMessage{
					Type:                 &toolType,
					ResponsesToolMessage: &schemas.ResponsesToolMessage{Name: schemas.Ptr("lookup")},
				},
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "computer action",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{ResponsesToolMessage: &schemas.ResponsesToolMessage{
					Action: &schemas.ResponsesToolMessageActionStruct{
						ResponsesComputerToolCallAction: &schemas.ResponsesComputerToolCallAction{Type: "wait"},
					},
				}},
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "partial image",
			response: &schemas.BifrostResponsesStreamResponse{
				Type:            schemas.ResponsesStreamResponseTypeImageGenerationCallPartialImage,
				PartialImageB64: schemas.Ptr("base64-image"),
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "completed image",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{ResponsesToolMessage: &schemas.ResponsesToolMessage{
					ResponsesImageGenerationCall: &schemas.ResponsesImageGenerationCall{Result: "base64-image"},
				}},
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "search results",
			response: &schemas.BifrostResponsesStreamResponse{
				Type:          schemas.ResponsesStreamResponseTypeWebSearchCallResultsCompleted,
				SearchResults: []schemas.SearchResult{{}},
			},
			wantOutput: true,
		},
		{
			name: "rendered search content",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartDone,
				Part: &schemas.ResponsesMessageContentBlock{
					ResponsesOutputMessageContentRenderedContent: &schemas.ResponsesOutputMessageContentRenderedContent{RenderedContent: "<p>result</p>"},
				},
			},
			wantOutput: true,
		},
		{
			name: "encrypted reasoning",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{ResponsesReasoning: &schemas.ResponsesReasoning{
					EncryptedContent: &encrypted,
				}},
			},
			wantOutput: true,
		},
		{
			name: "tool result",
			response: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{ResponsesToolMessage: &schemas.ResponsesToolMessage{
					Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: &toolOutput},
				}},
			},
			wantOutput: true,
		},
		{
			name: "completed response with output",
			response: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{Output: []schemas.ResponsesMessage{*messageWithText()}},
			},
			wantOutput: true,
			wantToken:  true,
		},
		{
			name: "incomplete response with output",
			response: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeIncomplete,
				Response: &schemas.BifrostResponsesResponse{Output: []schemas.ResponsesMessage{*messageWithText()}},
			},
			wantOutput: true,
			wantToken:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := responsesEventHasOutput(tt.response); got != tt.wantOutput {
				t.Fatalf("responsesEventHasOutput() = %v, want %v", got, tt.wantOutput)
			}
			if got := responsesEventHasToken(tt.response); got != tt.wantToken {
				t.Fatalf("responsesEventHasToken() = %v, want %v", got, tt.wantToken)
			}
		})
	}
}

func TestTTFTRequiresGatewayRequestClock(t *testing.T) {
	text := "hello"
	state := &State{}
	state.ObserveChatStreamOutput(&schemas.BifrostChatResponse{
		Choices: []schemas.BifrostResponseChoice{{
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &text},
			},
		}},
		ExtraFields: schemas.BifrostResponseExtraFields{Latency: 20},
	})
	if state.TTFTMS != nil {
		t.Fatalf("provider metadata created a gateway timing observation: %#v", state.TTFTMS)
	}
	if !state.ProviderOutputObserved {
		t.Fatal("usable provider output must remain recorded when the timing clock is unavailable")
	}
}

func TestBufferedOutputIsObservedWithoutTTFT(t *testing.T) {
	arrivedAt := time.Now().Add(-10 * time.Millisecond)
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat},
		},
		ProviderCompletedAt: arrivedAt,
	}
	response := validUnaryChatProviderResponse()
	response.Choices[0].ChatNonStreamResponseChoice.Message.Content = &schemas.ChatMessageContent{
		ContentStr: schemas.Ptr("hello"),
	}
	if err := (DefaultAdapter{}).IngestResponse(state, &schemas.BifrostResponse{
		ChatResponse: response,
	}, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}

	if !state.ProviderOutputObserved || !state.providerOutputEmitted {
		t.Fatalf("buffered provider output was not recorded: %#v", state)
	}
	if state.TTFTMS != nil {
		t.Fatalf("buffered provider output must not record TTFT: %#v", state.TTFTMS)
	}
	if !state.FirstOutputAt.Equal(arrivedAt) {
		t.Fatal("buffered first output must use provider arrival, excluding validation time")
	}
}

func TestCacheReadSavingsUsesSettledMeterAndComparableInputRate(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens:       {billing.RatePerMillionTokens: "1000000"},
				billing.MeterCachedInputTokens: {billing.RatePerMillionTokens: "100000"},
			}}},
		},
		FinalMeters: []catalog.MeterEstimate{{
			MeterKey:  billing.MeterCachedInputTokens,
			RateKey:   billing.RatePerMillionTokens,
			RateUSD:   "100000",
			Quantity:  "100",
			AmountUSD: "10",
		}},
	}

	savings, err := cacheReadSavingsUSD(state)
	if err != nil {
		t.Fatalf("cacheReadSavingsUSD returned error: %v", err)
	}
	if savings == nil || *savings != "90" {
		t.Fatalf("cache savings = %#v, want 90", savings)
	}
}

func TestCacheReadSavingsUsesPromptContextTier(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens: {
					billing.RatePerMillionTokens: "1000000",
					"per_mill_context_gt_272k":   "2000000",
				},
				billing.MeterCachedInputTokens: {billing.RatePerMillionTokens: "100000"},
			}}},
		},
		Signals: &StandardSignals{Prompt: 272001, Cached: 100},
		FinalMeters: []catalog.MeterEstimate{{
			MeterKey:  billing.MeterCachedInputTokens,
			RateKey:   billing.RatePerMillionTokens,
			RateUSD:   "100000",
			Quantity:  "100",
			AmountUSD: "10",
		}},
	}

	savings, err := cacheReadSavingsUSD(state)
	if err != nil {
		t.Fatalf("cacheReadSavingsUSD returned error: %v", err)
	}
	if savings == nil || *savings != "190" {
		t.Fatalf("long-context cache savings = %#v, want 190", savings)
	}
}

func TestCacheReadSavingsDoesNotTreatCacheWritesAsSavings(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens:           {billing.RatePerMillionTokens: "1000000"},
				billing.MeterCacheWriteInputTokens: {billing.RatePerMillionTokens: "1250000"},
			}}},
		},
		Signals: &StandardSignals{Prompt: 100, CacheWrite: 100},
		FinalMeters: []catalog.MeterEstimate{{
			MeterKey:  billing.MeterCacheWriteInputTokens,
			RateKey:   billing.RatePerMillionTokens,
			RateUSD:   "1250000",
			Quantity:  "100",
			AmountUSD: "125",
		}},
	}
	savings, err := cacheReadSavingsUSD(state)
	if err != nil || savings == nil || *savings != "0" {
		t.Fatalf("cache-write savings = %#v, %v; want 0", savings, err)
	}
	overhead, err := cacheWriteOverheadUSD(state)
	if err != nil || overhead == nil || *overhead != "25" {
		t.Fatalf("cache-write overhead = %#v, %v; want 25", overhead, err)
	}
}

func TestCacheWriteOverheadKeepsAnthropicTTLMetersSeparate(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
				billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
				billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
			}}},
		},
		Signals: &StandardSignals{Prompt: 500, CacheWrite5m: 200, CacheWrite1h: 300},
		FinalMeters: []catalog.MeterEstimate{
			{
				MeterKey:  billing.MeterCacheWrite5mInputTokens,
				RateKey:   billing.RatePerMillionTokens,
				RateUSD:   "1250000",
				Quantity:  "200",
				AmountUSD: "250",
			},
			{
				MeterKey:  billing.MeterCacheWrite1hInputTokens,
				RateKey:   billing.RatePerMillionTokens,
				RateUSD:   "2000000",
				Quantity:  "300",
				AmountUSD: "600",
			},
		},
	}

	overhead, err := cacheWriteOverheadUSD(state)
	if err != nil || overhead == nil || *overhead != "350" {
		t.Fatalf("split cache-write overhead = %#v, %v; want 350", overhead, err)
	}
}

func TestCacheWriteOverheadUsesPromptContextTier(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
				billing.MeterInputTokens: {
					billing.RatePerMillionTokens: "1000000",
					"per_mill_context_gt_272k":   "2000000",
				},
				billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "4000000"},
			}}},
		},
		Signals: &StandardSignals{
			Prompt:       272001,
			CacheWrite1h: 100,
		},
		FinalMeters: []catalog.MeterEstimate{{
			MeterKey:  billing.MeterCacheWrite1hInputTokens,
			RateKey:   billing.RatePerMillionTokens,
			RateUSD:   "4000000",
			Quantity:  "100",
			AmountUSD: "400",
		}},
	}

	overhead, err := cacheWriteOverheadUSD(state)
	if err != nil || overhead == nil || *overhead != "200" {
		t.Fatalf("long-context cache-write overhead = %#v, %v; want 200", overhead, err)
	}
}

func TestCacheEconomicsUseTheRequestLevelOrdinaryInputCounterfactual(t *testing.T) {
	t.Run("cache read savings include ordinary-meter rounding", func(t *testing.T) {
		state := &State{
			Pair: Pair{
				Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens:       {billing.RatePerMillionTokens: "0.0000000000000000000000000000015"},
					billing.MeterCachedInputTokens: {billing.RatePerMillionTokens: "0.0000000000000000000000000000001"},
				}}},
			},
			FinalMeters: []catalog.MeterEstimate{
				{MeterKey: billing.MeterInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "0.0000000000000000000000000000015", Quantity: "1", AmountUSD: "0.000000000000000000000000000000000002"},
				{MeterKey: billing.MeterCachedInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "0.0000000000000000000000000000001", Quantity: "1", AmountUSD: "0.000000000000000000000000000000000001"},
			},
		}
		savings, err := cacheReadSavingsUSD(state)
		if err != nil || savings == nil || *savings != "0" {
			t.Fatalf("cache read savings = %#v, %v; want 0", savings, err)
		}
	})

	t.Run("cache write overhead includes ordinary-meter rounding", func(t *testing.T) {
		state := &State{
			Pair: Pair{
				Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens:           {billing.RatePerMillionTokens: "0.0000000000000000000000000000005"},
					billing.MeterCacheWriteInputTokens: {billing.RatePerMillionTokens: "0.0000000000000000000000000000015"},
				}}},
			},
			FinalMeters: []catalog.MeterEstimate{
				{MeterKey: billing.MeterInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "0.0000000000000000000000000000005", Quantity: "1", AmountUSD: "0.000000000000000000000000000000000001"},
				{MeterKey: billing.MeterCacheWriteInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "0.0000000000000000000000000000015", Quantity: "1", AmountUSD: "0.000000000000000000000000000000000002"},
			},
		}
		overhead, err := cacheWriteOverheadUSD(state)
		if err != nil || overhead == nil || *overhead != "0.000000000000000000000000000000000002" {
			t.Fatalf("cache write overhead = %#v, %v; want 2", overhead, err)
		}
	})
}

func TestMixedCacheEconomicsMatchRequestLevelCounterfactual(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1234567"},
		billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "123456"},
		billing.MeterCacheWriteInputTokens:   {billing.RatePerMillionTokens: "1600000"},
		billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1800000"},
		billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2500000"},
	}
	rate := func(meter string) *money.USD {
		value, err := billing.ParseUSD(pricing[meter][billing.RatePerMillionTokens])
		if err != nil {
			t.Fatalf("invalid test rate for %s", meter)
		}
		return value
	}
	ordinaryRate := rate(billing.MeterInputTokens)

	for _, ordinary := range []int{0, 1, 999, 1000} {
		for _, read := range []int{0, 1, 17} {
			for _, genericWrite := range []int{0, 1, 11} {
				for _, write5m := range []int{0, 3} {
					for _, write1h := range []int{0, 5} {
						name := fmt.Sprintf("ordinary=%d/read=%d/generic=%d/5m=%d/1h=%d", ordinary, read, genericWrite, write5m, write1h)
						t.Run(name, func(t *testing.T) {
							state := &State{
								Pair: Pair{
									Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
								},
								Signals: &StandardSignals{
									Prompt:       ordinary + read + genericWrite + write5m + write1h,
									Cached:       read,
									CacheWrite:   genericWrite,
									CacheWrite5m: write5m,
									CacheWrite1h: write1h,
								},
							}
							if _, err := calculateBaseUpstreamCost(state, nil); err != nil {
								t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
							}

							ordinaryCost := billing.CostPerMillion(ordinary, ordinaryRate)
							readCost := billing.CostPerMillion(read, rate(billing.MeterCachedInputTokens))
							readAsOrdinary := new(money.USD).Sub(
								billing.CostPerMillion(ordinary+read, ordinaryRate),
								ordinaryCost,
							)
							wantSavings := new(money.USD)
							if readAsOrdinary.Cmp(readCost) > 0 {
								wantSavings.Sub(readAsOrdinary, readCost)
							}

							writeQuantity := genericWrite + write5m + write1h
							writeCost := new(money.USD).Add(
								billing.CostPerMillion(genericWrite, rate(billing.MeterCacheWriteInputTokens)),
								billing.CostPerMillion(write5m, rate(billing.MeterCacheWrite5mInputTokens)),
							)
							writeCost.Add(writeCost, billing.CostPerMillion(write1h, rate(billing.MeterCacheWrite1hInputTokens)))
							writeAsOrdinary := new(money.USD).Sub(
								billing.CostPerMillion(ordinary+writeQuantity, ordinaryRate),
								ordinaryCost,
							)
							wantOverhead := new(money.USD)
							if writeCost.Cmp(writeAsOrdinary) > 0 {
								wantOverhead.Sub(writeCost, writeAsOrdinary)
							}

							savings, savingsErr := cacheReadSavingsUSD(state)
							overhead, overheadErr := cacheWriteOverheadUSD(state)
							if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil {
								t.Fatalf("cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
							}
							if *savings != wantSavings.String() || *overhead != wantOverhead.String() {
								t.Fatalf("cache economics = savings %s overhead %s, want %s and %s", *savings, *overhead, wantSavings, wantOverhead)
							}
						})
					}
				}
			}
		}
	}
}

func FuzzCacheEconomicsMatchIndependentRequestCounterfactual(f *testing.F) {
	seeds := []struct {
		ordinary, read, genericWrite, write5m, write1h   uint32
		inputRate, readRate, genericRate, rate5m, rate1h uint32
	}{
		{},
		{ordinary: 1, read: 1, genericWrite: 1, write5m: 1, write1h: 1, inputRate: 1_500_000, readRate: 100_000, genericRate: 1_600_000, rate5m: 1_800_000, rate1h: 2_500_000},
		{ordinary: 271_996, read: 1, genericWrite: 1, write5m: 1, write1h: 1, inputRate: 999_999, readRate: 1, genericRate: 1_000_000, rate5m: 1_000_001, rate1h: 4_000_000},
		{ordinary: 271_997, read: 1, genericWrite: 1, write5m: 1, write1h: 1, inputRate: 1_000_001, readRate: 2_000_000, genericRate: 500_000, rate5m: 1_000_001, rate1h: 1},
		{ordinary: 999_999, read: 1, genericWrite: 999_999, write5m: 1, write1h: 1_000_000, inputRate: 1, readRate: 999_999, genericRate: 1_000_000, rate5m: 1_000_001, rate1h: 10_000_000},
	}
	for _, seed := range seeds {
		f.Add(seed.ordinary, seed.read, seed.genericWrite, seed.write5m, seed.write1h, seed.inputRate, seed.readRate, seed.genericRate, seed.rate5m, seed.rate1h)
	}

	f.Fuzz(func(t *testing.T, ordinaryRaw uint32, readRaw uint32, genericRaw uint32, write5mRaw uint32, write1hRaw uint32, inputRateRaw uint32, readRateRaw uint32, genericRateRaw uint32, rate5mRaw uint32, rate1hRaw uint32) {
		const quantityRange = uint32(1_000_002)
		const rateRange = uint32(10_000_001)
		ordinary := int(ordinaryRaw % quantityRange)
		read := int(readRaw % quantityRange)
		genericWrite := int(genericRaw % quantityRange)
		write5m := int(write5mRaw % quantityRange)
		write1h := int(write1hRaw % quantityRange)
		inputRate := uint64(inputRateRaw%rateRange) + 1
		readRate := uint64(readRateRaw%rateRange) + 1
		genericRate := uint64(genericRateRaw%rateRange) + 1
		rate5m := uint64(rate5mRaw%rateRange) + 1
		rate1h := uint64(rate1hRaw%rateRange) + 1

		pricing := catalog.Pricing{
			billing.MeterInputTokens:             {billing.RatePerMillionTokens: strconv.FormatUint(inputRate, 10)},
			billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: strconv.FormatUint(readRate, 10)},
			billing.MeterCacheWriteInputTokens:   {billing.RatePerMillionTokens: strconv.FormatUint(genericRate, 10)},
			billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: strconv.FormatUint(rate5m, 10)},
			billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: strconv.FormatUint(rate1h, 10)},
		}
		state := &State{
			Pair: Pair{
				Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
			},
			Signals: &StandardSignals{
				Prompt:       ordinary + read + genericWrite + write5m + write1h,
				Cached:       read,
				CacheWrite:   genericWrite,
				CacheWrite5m: write5m,
				CacheWrite1h: write1h,
			},
		}
		actualTotal, err := calculateBaseUpstreamCost(state, nil)
		if err != nil {
			t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
		}

		ordinaryCost := referenceCostPerMillion(ordinary, inputRate)
		readCost := referenceCostPerMillion(read, readRate)
		genericCost := referenceCostPerMillion(genericWrite, genericRate)
		write5mCost := referenceCostPerMillion(write5m, rate5m)
		write1hCost := referenceCostPerMillion(write1h, rate1h)
		wantTotal := new(money.USD).Add(ordinaryCost, readCost)
		wantTotal.Add(wantTotal, genericCost)
		wantTotal.Add(wantTotal, write5mCost)
		wantTotal.Add(wantTotal, write1hCost)
		if actualTotal != wantTotal.String() {
			t.Fatalf("settled cache total = %s, want %s; meters=%#v", actualTotal, wantTotal, state.FinalMeters)
		}

		readMarginal := new(money.USD).Sub(referenceCostPerMillion(ordinary+read, inputRate), ordinaryCost)
		wantSavings := new(money.USD)
		if readMarginal.Cmp(readCost) > 0 {
			wantSavings.Sub(readMarginal, readCost)
		}
		writeQuantity := genericWrite + write5m + write1h
		writeMarginal := new(money.USD).Sub(referenceCostPerMillion(ordinary+writeQuantity, inputRate), ordinaryCost)
		writeCost := new(money.USD).Add(genericCost, write5mCost)
		writeCost.Add(writeCost, write1hCost)
		wantOverhead := new(money.USD)
		if writeCost.Cmp(writeMarginal) > 0 {
			wantOverhead.Sub(writeCost, writeMarginal)
		}

		savings, savingsErr := cacheReadSavingsUSD(state)
		overhead, overheadErr := cacheWriteOverheadUSD(state)
		if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil {
			t.Fatalf("cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
		}
		if *savings != wantSavings.String() || *overhead != wantOverhead.String() {
			t.Fatalf("cache economics = %s/%s, want %s/%s", *savings, *overhead, wantSavings, wantOverhead)
		}
	})
}

func TestCacheEconomicsDoNotAffectSettlementWhenComparableInputRateIsMissing(t *testing.T) {
	for _, meterKey := range []string{
		billing.MeterCachedInputTokens,
		billing.MeterCacheWriteInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
		billing.MeterCacheWrite12hInputTokens,
	} {
		t.Run(meterKey, func(t *testing.T) {
			state := &State{
				Pair: Pair{
					Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: catalog.Pricing{
						meterKey: {billing.RatePerMillionTokens: "2000000"},
					}}},
				},
				Signals: &StandardSignals{Prompt: 100},
			}
			switch meterKey {
			case billing.MeterCachedInputTokens:
				state.Signals.(*StandardSignals).Cached = 100
			case billing.MeterCacheWriteInputTokens:
				state.Signals.(*StandardSignals).CacheWrite = 100
			case billing.MeterCacheWrite5mInputTokens:
				state.Signals.(*StandardSignals).CacheWrite5m = 100
			case billing.MeterCacheWrite1hInputTokens:
				state.Signals.(*StandardSignals).CacheWrite1h = 100
			case billing.MeterCacheWrite12hInputTokens:
				state.Signals.(*StandardSignals).CacheWrite12h = 100
			}
			cost, err := calculateBaseUpstreamCost(state, nil)
			if err != nil || cost != "200" || len(state.FinalMeters) != 1 {
				t.Fatalf("settlement = cost %q meters %#v error %v", cost, state.FinalMeters, err)
			}
			if _, err := cacheReadSavingsUSD(state); meterKey == billing.MeterCachedInputTokens && err == nil {
				t.Fatal("cache-read derivation unexpectedly invented a comparable input rate")
			}
			if _, err := cacheWriteOverheadUSD(state); meterKey != billing.MeterCachedInputTokens && err == nil {
				t.Fatal("cache-write derivation unexpectedly invented a comparable input rate")
			}
		})
	}
}

func TestCacheEconomicsFloorNonBenefitsAtZero(t *testing.T) {
	tests := []struct {
		name         string
		meterKey     string
		meterRate    string
		wantSavings  string
		wantOverhead string
	}{
		{
			name:         "no cache usage",
			wantSavings:  "0",
			wantOverhead: "0",
		},
		{
			name:         "cache read at ordinary input rate",
			meterKey:     billing.MeterCachedInputTokens,
			meterRate:    "1000000",
			wantSavings:  "0",
			wantOverhead: "0",
		},
		{
			name:         "cache read above ordinary input rate",
			meterKey:     billing.MeterCachedInputTokens,
			meterRate:    "2000000",
			wantSavings:  "0",
			wantOverhead: "0",
		},
		{
			name:         "cache write at ordinary input rate",
			meterKey:     billing.MeterCacheWriteInputTokens,
			meterRate:    "1000000",
			wantSavings:  "0",
			wantOverhead: "0",
		},
		{
			name:         "cache write below ordinary input rate",
			meterKey:     billing.MeterCacheWriteInputTokens,
			meterRate:    "500000",
			wantSavings:  "0",
			wantOverhead: "0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pricing := catalog.Pricing{
				billing.MeterInputTokens: {billing.RatePerMillionTokens: "1000000"},
			}
			signals := &StandardSignals{}
			if tt.meterKey != "" {
				pricing[tt.meterKey] = map[string]string{billing.RatePerMillionTokens: tt.meterRate}
				signals.Prompt = 100
				switch tt.meterKey {
				case billing.MeterCachedInputTokens:
					signals.Cached = 100
				case billing.MeterCacheWriteInputTokens:
					signals.CacheWrite = 100
				}
			}
			state := &State{
				Pair: Pair{
					Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
				},
				Signals: signals,
			}
			if _, err := calculateBaseUpstreamCost(state, nil); err != nil {
				t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
			}
			savings, savingsErr := cacheReadSavingsUSD(state)
			overhead, overheadErr := cacheWriteOverheadUSD(state)
			if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil {
				t.Fatalf("cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
			}
			if *savings != tt.wantSavings || *overhead != tt.wantOverhead {
				t.Fatalf("cache economics = savings %s, overhead %s; want %s, %s", *savings, *overhead, tt.wantSavings, tt.wantOverhead)
			}
		})
	}
}

func TestEveryActiveCatalogDeploymentCacheEconomics(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		Pricing catalog.Pricing            `json:"pricing"`
		Routes  map[string]json.RawMessage `json:"routes"`
	}
	type matrixRoute struct {
		ProviderID string `json:"providerId"`
	}
	deployments := map[string]matrixDeployment{}
	routes := map[string]matrixRoute{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatalf("decode catalog routes: %v", err)
	}

	cacheMeters := []string{
		billing.MeterCachedInputTokens,
		billing.MeterCacheWriteInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
		billing.MeterCacheWrite12hInputTokens,
	}
	providerMeters := map[string]map[string]bool{}
	deploymentIDs := make([]string, 0, len(deployments))
	for deploymentID := range deployments {
		deploymentIDs = append(deploymentIDs, deploymentID)
	}
	slices.Sort(deploymentIDs)

	for _, deploymentID := range deploymentIDs {
		for _, routeID := range slices.Sorted(maps.Keys(deployments[deploymentID].Routes)) {
			pricing := deployments[deploymentID].Pricing
			providerID := routes[routeID].ProviderID
			if providerID == "" {
				t.Fatalf("%s route %s has no provider", deploymentID, routeID)
			}
			for _, meterKey := range cacheMeters {
				meterRates := pricing[meterKey]
				priced := len(meterRates) > 0
				if priced {
					if providerMeters[providerID] == nil {
						providerMeters[providerID] = map[string]bool{}
					}
					providerMeters[providerID][meterKey] = true
				}

				modes := []struct {
					name   string
					prompt int
				}{
					{name: "standard", prompt: 1000},
				}
				for rateKey := range pricing[billing.MeterInputTokens] {
					if cutoff, ok := billing.ContextCutoff(rateKey); ok {
						modes = append(modes, struct {
							name   string
							prompt int
						}{name: rateKey, prompt: cutoff + 1})
					}
				}

				for _, mode := range modes {
					t.Run(deploymentID+"/"+routeID+"/"+meterKey+"/"+mode.name, func(t *testing.T) {
						signals := &StandardSignals{Prompt: mode.prompt}
						switch meterKey {
						case billing.MeterCachedInputTokens:
							signals.Cached = mode.prompt
						case billing.MeterCacheWriteInputTokens:
							signals.CacheWrite = mode.prompt
						case billing.MeterCacheWrite5mInputTokens:
							signals.CacheWrite5m = mode.prompt
						case billing.MeterCacheWrite1hInputTokens:
							signals.CacheWrite1h = mode.prompt
						case billing.MeterCacheWrite12hInputTokens:
							signals.CacheWrite12h = mode.prompt
						}
						state := &State{
							Pair: Pair{
								Resolution: &catalog.ResolvedRequest{Deployment: catalog.Deployment{Pricing: pricing}},
							},
							Signals: signals,
						}
						if _, err := calculateBaseUpstreamCost(state, nil); err != nil {
							t.Fatalf("calculateBaseUpstreamCost returned error: %v", err)
						}
						meter := findMeterEstimate(state.FinalMeters, meterKey)
						if !priced {
							if meter != nil {
								t.Fatalf("unpriced cache detail produced %s: %#v", meterKey, state.FinalMeters)
							}
							inputMeter := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)
							if meterQuantity(inputMeter) != strconv.Itoa(mode.prompt) {
								t.Fatalf("unpriced %s did not remain ordinary input: %#v", meterKey, state.FinalMeters)
							}
							savings, savingsErr := cacheReadSavingsUSD(state)
							overhead, overheadErr := cacheWriteOverheadUSD(state)
							if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil || *savings != "0" || *overhead != "0" {
								t.Fatalf("unpriced cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
							}
							return
						}
						if meter == nil {
							t.Fatalf("final price omitted %s: %#v", meterKey, state.FinalMeters)
						}
						meterCostUSD, err := billing.ParseUSD(meter.AmountUSD)
						if err != nil {
							t.Fatalf("parse settled cache cost: %v", err)
						}
						_, inputRate, ok := billing.PricingRate(pricing, billing.MeterInputTokens, billing.TokenRateForPrompt(mode.prompt))
						if !ok {
							t.Fatal("deployment has no comparable ordinary input rate")
						}
						ordinaryCost := billing.CostPerMillion(mode.prompt, inputRate)
						wantSavings := new(money.USD)
						wantOverhead := new(money.USD)
						if meterKey == billing.MeterCachedInputTokens && ordinaryCost.Cmp(meterCostUSD) > 0 {
							wantSavings.Sub(ordinaryCost, meterCostUSD)
						}
						if meterKey != billing.MeterCachedInputTokens && meterCostUSD.Cmp(ordinaryCost) > 0 {
							wantOverhead.Sub(meterCostUSD, ordinaryCost)
						}
						savings, savingsErr := cacheReadSavingsUSD(state)
						overhead, overheadErr := cacheWriteOverheadUSD(state)
						if savingsErr != nil || overheadErr != nil || savings == nil || overhead == nil {
							t.Fatalf("cache economics = savings %#v (%v), overhead %#v (%v)", savings, savingsErr, overhead, overheadErr)
						}
						if *savings != wantSavings.String() || *overhead != wantOverhead.String() {
							t.Fatalf("cache economics = savings %s, overhead %s; want %s, %s", *savings, *overhead, wantSavings, wantOverhead)
						}
					})
				}
			}
		}
	}

	claudeCacheMeters := []string{
		billing.MeterCachedInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
	}
	// AWS, Azure and Google Cloud also serve models of other authors, which write their caches for
	// a single period, and GPT models write theirs for 30 minutes or, but for Google Cloud, 12 hours.
	wantProviderMeters := map[string][]string{
		"anthropic":    claudeCacheMeters,
		"aws":          append([]string{billing.MeterCacheWriteInputTokens}, claudeCacheMeters...),
		"google-cloud": append([]string{billing.MeterCacheWriteInputTokens}, claudeCacheMeters...),
		"azure":        append([]string{billing.MeterCacheWriteInputTokens, billing.MeterCacheWrite12hInputTokens}, claudeCacheMeters...),
		"chutes": {
			billing.MeterCachedInputTokens,
		},
		"openai": {
			billing.MeterCachedInputTokens,
			billing.MeterCacheWriteInputTokens,
			billing.MeterCacheWrite12hInputTokens,
		},
	}
	if len(providerMeters) != len(wantProviderMeters) {
		t.Fatalf("cache-priced providers = %#v, want %#v", providerMeters, wantProviderMeters)
	}
	for providerID, wantMeters := range wantProviderMeters {
		actual := providerMeters[providerID]
		if len(actual) != len(wantMeters) {
			t.Fatalf("%s cache meters = %#v, want %#v", providerID, actual, wantMeters)
		}
		for _, meterKey := range wantMeters {
			if !actual[meterKey] {
				t.Fatalf("%s does not exercise %s", providerID, meterKey)
			}
		}
	}
}

func TestPrepareFinalStatePersistsBothCacheEconomics(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
		billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "100000"},
		billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
		billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
	}
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: mustMoney("1200"),
				KeyID:                   "key",
				OrganizationID:          "org",
				ProviderKey:             "anthropic",
				ProductKey:              "claude",
				RequestID:               "request",
				UpstreamByok:            "stogas",
				UserID:                  "user",
			},
			Hold: HoldEstimate{
				EstimatedUpstreamCostUSD: "1200",
				Meters: []catalog.MeterEstimate{{
					MeterKey:     billing.MeterCacheWrite1hInputTokens,
					RateKey:      billing.RatePerMillionTokens,
					RateUSD:      "2000000",
					Quantity:     "600",
					AmountUSD:    "1200",
					HoldRequired: true,
				}},
			},
			Resolution: &catalog.ResolvedRequest{
				Provider: schemas.Anthropic,
				Route:    catalog.RouteChat,
				Model:    "claude",
				Deployment: catalog.Deployment{
					ID:      "anthropic-claude",
					ModelID: "claude",
					Pricing: pricing,
					RouteID: "anthropic-messages",
				},
			},
		},
		UpstreamCostUSD: "860",
		FinalMeters: []catalog.MeterEstimate{
			{MeterKey: billing.MeterCachedInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "100000", Quantity: "100", AmountUSD: "10"},
			{MeterKey: billing.MeterCacheWrite5mInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "1250000", Quantity: "200", AmountUSD: "250"},
			{MeterKey: billing.MeterCacheWrite1hInputTokens, RateKey: billing.RatePerMillionTokens, RateUSD: "2000000", Quantity: "300", AmountUSD: "600"},
		},
		RequestType: string(schemas.ChatCompletionRequest),
		Signals:     &StandardSignals{Prompt: 600, Cached: 100, CacheWrite5m: 200, CacheWrite1h: 300},
		StartedAt:   time.Now().UTC(),
	}
	state.beginProviderAttempt(time.Now().UTC())

	event := PrepareFinalState(state)
	if event == nil {
		t.Fatal("PrepareFinalState returned nil")
	}
	if event.Usage.CacheReadSavingsUSD == nil || *event.Usage.CacheReadSavingsUSD != "90" {
		t.Fatalf("cache-read savings = %#v, want 90", event.Usage.CacheReadSavingsUSD)
	}
	if event.Usage.CacheWriteOverheadUSD == nil || *event.Usage.CacheWriteOverheadUSD != "350" {
		t.Fatalf("cache-write overhead = %#v, want 350", event.Usage.CacheWriteOverheadUSD)
	}
	if event.Usage.UpstreamCostUSD != "860" || event.Usage.BilledCostUSD != "860" {
		t.Fatalf("cache economics changed billing: upstream=%s billed=%s", event.Usage.UpstreamCostUSD, event.Usage.BilledCostUSD)
	}
	for _, meterKey := range []string{
		billing.MeterCachedInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
	} {
		if _, ok := event.Usage.Meters[meterKey]; !ok {
			t.Fatalf("pricing bag omitted %s: %#v", meterKey, event.Usage.Meters)
		}
	}
}

func stringPointer(value string) *string {
	return &value
}

func TestRequestLogPricingBagCompactsDuplicateMetersBeforeRounding(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens: {billing.RatePerMillionTokens: "0.000000000000000000000000000000000001"},
				}},
			},
		},
		FinalMeters: []catalog.MeterEstimate{
			{
				AmountUSD: "0.000000000000000000000000000000000001",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "1",
				RateKey:   billing.RatePerMillionTokens,
			},
			{
				AmountUSD: "0.000000000000000000000000000000000001",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "1",
				RateKey:   billing.RatePerMillionTokens,
			},
		},
	}

	meters, total, err := canonicalizeMeters(state.FinalMeters, state.Resolution.Deployment.Pricing)
	if err != nil {
		t.Fatalf("canonicalizeMeters returned error: %v", err)
	}
	state.FinalMeters = meters
	state.UpstreamCostUSD = total
	pricing := metersForState(state)
	assertPricingBagEntry(t, pricing, billing.MeterInputTokens, billing.RatePerMillionTokens, "2", "0.000000000000000000000000000000000001")
	if total != "0.000000000000000000000000000000000001" {
		t.Fatalf("expected compacted meter total one USD quantum, got %s", total)
	}

	authorizer := &fakeBillingAuthorizer{}
	state.Authorization = &billing.Authorization{
		AuthorizedBilledCostUSD: mustMoney("0.000000000000000000000000000000000002"),
		RequestID:               "request",
	}
	state.Hold.EstimatedUpstreamCostUSD = "0.000000000000000000000000000000000002"
	state.Hold.Meters = []catalog.MeterEstimate{{
		AmountUSD:    "0.000000000000000000000000000000000002",
		HoldRequired: true,
		MeterKey:     billing.MeterInputTokens,
		Quantity:     "2",
		RateKey:      billing.RatePerMillionTokens,
	}}
	state.UpstreamCostUSD = total
	state.StartedAt = time.Now().UTC()
	state.beginProviderAttempt(state.StartedAt)
	FinalizeState(context.Background(), authorizer, state)
	if len(authorizer.finalEvents) != 1 {
		t.Fatalf("expected one final event, got %d", len(authorizer.finalEvents))
	}
	event := authorizer.finalEvents[0]
	if event.Usage.UpstreamCostUSD != "0.000000000000000000000000000000000001" || event.Usage.BilledCostUSD != "0.000000000000000000000000000000000001" {
		t.Fatalf("managed costs must use compacted final meters, got upstream=%s billed=%s", event.Usage.UpstreamCostUSD, event.Usage.BilledCostUSD)
	}
	if event.Usage.Meters[billing.MeterInputTokens].Quantity != "2" {
		t.Fatalf("unexpected compacted pricing %#v", event.Usage.Meters)
	}
}

func TestCanonicalizeMetersRejectsInvalidBillingData(t *testing.T) {
	pricing := catalog.Pricing{
		billing.MeterInputTokens: {billing.RatePerMillionTokens: "1000000"},
	}
	valid := catalog.MeterEstimate{
		AmountUSD: "1",
		MeterKey:  billing.MeterInputTokens,
		Quantity:  "1",
		RateKey:   billing.RatePerMillionTokens,
		RateUSD:   "1000000",
	}
	tests := []struct {
		name   string
		meters []catalog.MeterEstimate
	}{
		{
			name: "negative quantity",
			meters: []catalog.MeterEstimate{{
				AmountUSD: "1",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "-1",
				RateKey:   billing.RatePerMillionTokens,
				RateUSD:   "1000000",
			}},
		},
		{
			name: "malformed amount mixed with valid meter",
			meters: []catalog.MeterEstimate{
				valid,
				{
					AmountUSD: "invalid",
					MeterKey:  billing.MeterInputTokens,
					Quantity:  "1",
					RateKey:   billing.RatePerMillionTokens,
					RateUSD:   "1000000",
				},
			},
		},
		{
			name: "catalog rate mismatch",
			meters: []catalog.MeterEstimate{{
				AmountUSD: "2",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "1",
				RateKey:   billing.RatePerMillionTokens,
				RateUSD:   "2000000",
			}},
		},
		{
			name: "unknown meter",
			meters: []catalog.MeterEstimate{{
				AmountUSD: "1",
				MeterKey:  "unknown",
				Quantity:  "1",
				RateKey:   billing.RatePerMillionTokens,
				RateUSD:   "1000000",
			}},
		},
		{
			name: "unknown rate",
			meters: []catalog.MeterEstimate{{
				AmountUSD: "1",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "1",
				RateKey:   "per_million_unknown",
				RateUSD:   "1000000",
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := canonicalizeMeters(tc.meters, pricing); err == nil {
				t.Fatal("canonicalizeMeters accepted invalid billing data")
			}
		})
	}
}

func TestPrepareFinalStateSettlesActualCostAndRejectsInvalidPricing(t *testing.T) {
	tests := []struct {
		name          string
		hold          string
		final         string
		providerError bool
		pricingError  bool
		wantDiscard   bool
	}{
		{name: "exact hold", hold: "100", final: "100"},
		{name: "above hold", hold: "100", final: "101"},
		{name: "provider error above hold", hold: "100", final: "101", providerError: true},
		{name: "missing hold", final: "1"},
		{name: "malformed hold", hold: "invalid", final: "1"},
		{name: "malformed final", hold: "100", final: "invalid", pricingError: true, wantDiscard: true},
		{name: "negative final", hold: "100", final: "-1", pricingError: true, wantDiscard: true},
		{name: "provider and pricing failure", hold: "100", final: "invalid", providerError: true, pricingError: true, wantDiscard: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const rateUSD = "1000000"
			var providerErr *schemas.BifrostError
			if tc.providerError {
				status := 500
				providerErr = &schemas.BifrostError{StatusCode: &status, Error: &schemas.ErrorField{Message: "provider failed"}}
			}
			holdMeters := []catalog.MeterEstimate(nil)
			finalMeters := []catalog.MeterEstimate(nil)
			if final, ok := new(big.Int).SetString(tc.final, 10); ok && final.Sign() > 0 {
				holdMeters = []catalog.MeterEstimate{{
					AmountUSD:    tc.hold,
					HoldRequired: true,
					MeterKey:     billing.MeterInputTokens,
					Quantity:     tc.hold,
					RateKey:      billing.RatePerMillionTokens,
					RateUSD:      rateUSD,
				}}
				finalMeters = []catalog.MeterEstimate{{
					AmountUSD: tc.final,
					MeterKey:  billing.MeterInputTokens,
					Quantity:  tc.final,
					RateKey:   billing.RatePerMillionTokens,
					RateUSD:   rateUSD,
				}}
			}
			state := &State{
				Pair: Pair{
					Authorization: &billing.Authorization{
						AuthorizedBilledCostUSD: mustMoney("100"),
						RequestID:               "request",
					},
					Hold: HoldEstimate{EstimatedUpstreamCostUSD: tc.hold, Meters: holdMeters},
					Resolution: &catalog.ResolvedRequest{
						Provider: schemas.OpenAI,
						Route:    catalog.RouteChat,
						Deployment: catalog.Deployment{Pricing: catalog.Pricing{
							billing.MeterInputTokens: {billing.RatePerMillionTokens: rateUSD},
						}},
					},
				},
				UpstreamCostUSD: tc.final,
				BifrostError:    providerErr,
				FinalMeters:     finalMeters,
				Signals:         &StandardSignals{Prompt: 1},
				StartedAt:       time.Now().UTC().Add(-time.Second),
				Response:        &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "response"}},
			}
			state.beginProviderAttempt(time.Now().UTC().Add(-time.Millisecond))
			event := PrepareFinalState(state)
			if event == nil {
				t.Fatal("PrepareFinalState returned nil")
			}
			wantStatus, wantCode := "success", 200
			if tc.providerError {
				wantStatus, wantCode = "provider_error", 500
			}
			if len(event.ProviderAttempts) != 1 || event.ProviderAttempts[0].Status != wantStatus ||
				event.ProviderAttempts[0].StatusCode == nil || *event.ProviderAttempts[0].StatusCode != wantCode {
				t.Fatalf("Stogas pricing changed the provider result: %#v", event.ProviderAttempts)
			}
			if !tc.wantDiscard {
				if state.BifrostError != providerErr || event.Usage.UpstreamCostUSD != tc.final {
					t.Fatalf("authorized final cost was changed: state=%#v event=%#v", state, event)
				}
				return
			}
			if state.UpstreamCostUSD != billing.ZeroChargeUSD || event.Usage.UpstreamCostUSD != billing.ZeroChargeUSD {
				t.Fatalf("unsafe final cost was not discarded: state=%#v event=%#v", state, event)
			}
			if (event.GatewayError != nil) != tc.pricingError {
				t.Fatal("handled zero-charge settlement must keep successful processing; fatal pricing errors must fail it")
			}
			if tc.pricingError && state.ProcessingError == nil {
				t.Fatal("internal pricing failure did not retain its Stogas error")
			}
			if providerErr == nil && state.BifrostError != nil {
				t.Fatalf("settlement guard changed the provider outcome: %#v", state.BifrostError)
			}
			if providerErr != nil && state.BifrostError != providerErr {
				t.Fatal("final-cost guard replaced the original provider error")
			}
			if tc.pricingError {
				wantResponseError := state.ProcessingError
				if providerErr != nil {
					wantResponseError = providerErr
				}
				if state.ResponseError() != wantResponseError {
					t.Fatal("wrong client-visible error")
				}
			} else if state.ResponseError() != providerErr {
				t.Fatal("discarding an unsafe charge must not introduce a client-visible error")
			}
			if state.Signals != nil || len(state.FinalMeters) != 0 {
				t.Fatalf("unsafe usage remained billable: signals=%#v meters=%#v", state.Signals, state.FinalMeters)
			}
		})
	}
}

func TestPricingMetricBagCarriesStackedCacheAndHostedToolMeters(t *testing.T) {
	state := &State{
		Pair: Pair{
			Hold: HoldEstimate{Meters: []catalog.MeterEstimate{
				{
					AmountUSD:    "100",
					MeterKey:     billing.MeterInputTokens,
					Quantity:     "1000",
					RateKey:      billing.RatePerMillionTokens,
					HoldRequired: true,
				},
				{
					AmountUSD:    "200",
					MeterKey:     billing.MeterCacheWrite1hInputTokens,
					Quantity:     "1000",
					RateKey:      billing.RatePerMillionTokens,
					HoldRequired: true,
				},
				{
					AmountUSD:    "300",
					MeterKey:     meterAnthropicWebSearchCalls,
					Quantity:     "2",
					RateKey:      billing.RatePerThousandCalls,
					HoldRequired: true,
				},
			}},
		},
		FinalMeters: []catalog.MeterEstimate{
			{
				AmountUSD: "50",
				MeterKey:  billing.MeterInputTokens,
				Quantity:  "500",
				RateKey:   billing.RatePerMillionTokens,
			},
			{
				AmountUSD: "80",
				MeterKey:  billing.MeterCacheWrite1hInputTokens,
				Quantity:  "400",
				RateKey:   billing.RatePerMillionTokens,
			},
			{
				AmountUSD: "150",
				MeterKey:  meterAnthropicWebSearchCalls,
				Quantity:  "1",
				RateKey:   billing.RatePerThousandCalls,
			},
		},
	}

	pricing := metersForState(state)
	assertPricingBagEntry(t, pricing, billing.MeterInputTokens, billing.RatePerMillionTokens, "500", "50")
	assertPricingBagEntry(t, pricing, billing.MeterCacheWrite1hInputTokens, billing.RatePerMillionTokens, "400", "80")
	assertPricingBagEntry(t, pricing, meterAnthropicWebSearchCalls, billing.RatePerThousandCalls, "1", "150")
	for _, forbidden := range []string{"hold", "final", "hold_meters", "final_meters", "total_cost_usd", "usageMetrics"} {
		if _, ok := pricing[forbidden]; ok {
			t.Fatalf("pricing bag must not expose fixed key %q: %#v", forbidden, pricing)
		}
	}
}

func assertPricingBagEntry(t *testing.T, bag billing.EventMeters, meterKey string, rateKey string, quantity string, amount string) {
	t.Helper()
	meter, ok := bag[meterKey]
	if !ok {
		t.Fatalf("missing pricing meter %s in %#v", meterKey, bag)
	}
	if meter.RateKey == nil || *meter.RateKey != rateKey || meter.Quantity != quantity || meter.USD == nil || *meter.USD != amount {
		t.Fatalf("unexpected pricing for %s: %#v", meterKey, meter)
	}
}

func compareMoneyStrings(left string, right string) int { return mustMoney(left).Cmp(mustMoney(right)) }

func TestOpenAIProviderHoldAddsSearchMeters(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"search_context_size":"low"},"max_completion_tokens":100}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if len(state.Hold.Meters) != 3 {
		t.Fatalf("expected token meters plus search call meter, got %#v", state.Hold.Meters)
	}
	searchMeter := state.Hold.Meters[2]
	if searchMeter.MeterKey != MeterOpenAIChatCompletionSearchModelCalls || searchMeter.RateKey != billing.RatePerThousandCalls {
		t.Fatalf("expected search model call meter, got %#v", searchMeter)
	}
	if state.Hold.EstimatedUpstreamCostUSD == "" || state.Hold.EstimatedUpstreamCostUSD == "0" {
		t.Fatalf("expected non-zero hold after search meter, got %#v", state.Hold)
	}
	// The model reads pages up to its context, so the hold covers the whole input limit, and
	// token limits reserve it.
	if input := findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens); input == nil || input.Quantity != strconv.Itoa(resolution.Deployment.MaxInputTokens) {
		t.Fatalf("input hold = %#v, want the deployment's %d input tokens", input, resolution.Deployment.MaxInputTokens)
	}
	if want := (HeldTokens{Input: int64(resolution.Deployment.MaxInputTokens), Output: int64(resolution.HeldOutputTokens())}); state.Hold.ReservedTokens != want {
		t.Fatalf("reserved tokens = %+v, want %+v", state.Hold.ReservedTokens, want)
	}
	// A live reply to a 17-word prompt at low context reported 16,467 prompt
	// tokens, the pages that the model read (July 28, 2026).
	state.Signals = &StandardSignals{Prompt: 16467, Completion: 33}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover the search content that the model bills as input: hold=%s final=%s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
	}
	// A request that OpenAI refused reports no usage and searched nothing.
	state.Signals = nil
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != billing.ZeroChargeUSD {
		t.Fatalf("a refused search request cost %s, want nothing", state.UpstreamCostUSD)
	}
}

func TestOpenAIChatSearchModelHoldAndFinalMetersUseContextRate(t *testing.T) {
	for _, tt := range []struct {
		name     string
		body     string
		meterKey string
		rateKey  string
	}{
		{
			name:     "search api generic rate",
			body:     `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"search_context_size":"high"},"max_completion_tokens":100}`,
			meterKey: MeterOpenAIChatCompletionSearchModelCalls,
			rateKey:  billing.RatePerThousandCalls,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(tt.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			state.Signals = &StandardSignals{
				Prompt:     resolution.InputTokenLimit(),
				Completion: resolution.OutputTokenLimit(),
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold must cover final search-model cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
			}
			holdMeter := findMeterEstimate(state.Hold.Meters, tt.meterKey)
			if holdMeter == nil {
				t.Fatalf("missing hold search meter: %#v", state.Hold.Meters)
			}
			if holdMeter.RateKey != tt.rateKey || holdMeter.Quantity != "1" || !holdMeter.HoldRequired {
				t.Fatalf("unexpected hold search meter: %#v", holdMeter)
			}
			finalMeter := findMeterEstimate(state.FinalMeters, tt.meterKey)
			if finalMeter == nil {
				t.Fatalf("missing final search meter: %#v", state.FinalMeters)
			}
			if finalMeter.RateKey != tt.rateKey || finalMeter.Quantity != "1" || finalMeter.HoldRequired {
				t.Fatalf("unexpected final search meter: %#v", finalMeter)
			}
			pricing := metersForState(state)
			for _, meterKey := range []string{billing.MeterInputTokens, billing.MeterOutputTokens} {
				if _, ok := pricing[meterKey]; !ok {
					t.Fatalf("search-model pricing bag must include token meter %s with tool meter, got %#v", meterKey, pricing)
				}
			}
			searchPricing, ok := pricing[tt.meterKey]
			if !ok {
				t.Fatalf("missing search meter pricing bag: %#v", pricing)
			}
			if searchPricing.Quantity != "1" || searchPricing.RateKey == nil || *searchPricing.RateKey != tt.rateKey || searchPricing.USD == nil {
				t.Fatalf("unexpected search pricing bag: %#v", searchPricing)
			}
		})
	}
}

func TestInputTextBytesIsUnpricedAndDistinguishesZeroFromUnknown(t *testing.T) {
	for _, text := range []string{"", "é🙂"} {
		body, err := json.Marshal(map[string]any{"model": "provider:openai gpt-5.5", "input": text})
		if err != nil {
			t.Fatal(err)
		}
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: body})
		if err != nil {
			t.Fatal(err)
		}
		meters := metersForState(&State{Pair: Pair{Resolution: resolution}})
		meter, ok := meters[billing.MeterInputTextBytes]
		if !ok || meter.Quantity != strconv.Itoa(len(text)) || meter.RateKey != nil || meter.RateUSD != nil || meter.USD != nil {
			t.Fatalf("decoded text meter = %#v (present %t)", meter, ok)
		}
	}
	if _, present := metersForState(&State{})[billing.MeterInputTextBytes]; present {
		t.Fatal("unknown decoded text size became a known zero")
	}
}

func TestOpenAIPromptCacheHoldCoversAllPossibleWrites(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		meterKey string
	}{
		{
			name:     "implicit breakpoint",
			body:     `{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":16}`,
			meterKey: billing.MeterCacheWriteInputTokens,
		},
		{
			name:     "explicit mode without breakpoints",
			body:     `{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":"hello"}],"prompt_cache_options":{"mode":"explicit"},"max_completion_tokens":16}`,
			meterKey: billing.MeterInputTokens,
		},
		{
			name:     "two explicit breakpoints",
			body:     `{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":[{"type":"text","text":"one","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"two","prompt_cache_breakpoint":{"mode":"explicit"}}]}],"prompt_cache_options":{"mode":"explicit"},"max_completion_tokens":16}`,
			meterKey: billing.MeterCacheWriteInputTokens,
		},
		{
			name:     "implicit and four explicit breakpoints",
			body:     `{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":[{"type":"text","text":"one","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"two","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"three","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"four","prompt_cache_breakpoint":{"mode":"explicit"}}]}],"max_completion_tokens":16}`,
			meterKey: billing.MeterCacheWriteInputTokens,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(tt.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			meter := findMeterEstimate(state.Hold.Meters, tt.meterKey)
			if meter == nil {
				t.Fatalf("missing %s hold meter: %#v", tt.meterKey, state.Hold.Meters)
			}
			expectedQuantity := big.NewInt(int64(resolution.InputTokenLimit())).String()
			if meter.Quantity != expectedQuantity {
				t.Fatalf("hold quantity = %s, want %s", meter.Quantity, expectedQuantity)
			}
			signals := &StandardSignals{Prompt: resolution.InputTokenLimit()}
			if tt.meterKey == billing.MeterCacheWriteInputTokens {
				signals.CacheWrite = resolution.InputTokenLimit()
			}
			state.Signals = signals
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold must cover all cache writes: hold=%s final=%s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}

func TestAnthropicProviderHoldReservesCacheWrite(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}],"cache_control":{"type":"ephemeral","ttl":"5m"},"max_completion_tokens":100}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	var found bool
	for _, meter := range state.Hold.Meters {
		if meter.MeterKey == billing.MeterCacheWrite5mInputTokens {
			found = true
			expectedQuantity := big.NewInt(int64(resolution.InputTokenLimit())).String()
			if meter.Quantity != expectedQuantity {
				t.Fatalf("expected cache write hold quantity %s, got %s", expectedQuantity, meter.Quantity)
			}
		}
	}
	if !found {
		t.Fatalf("expected Anthropic hold to include requested 5m cache write meter, got %#v", state.Hold.Meters)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens) != nil {
		t.Fatalf("cache-write hold must not reserve the same prompt as ordinary input: %#v", state.Hold.Meters)
	}
	if state.Hold.EstimatedUpstreamCostUSD == "" || state.Hold.EstimatedUpstreamCostUSD == "0" {
		t.Fatalf("expected non-zero Anthropic hold, got %#v", state.Hold)
	}
}

func TestAnthropicHoldCoversWorstCaseOneHourCacheWrite(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}],"cache_control":{"type":"ephemeral","ttl":"1h"},"max_completion_tokens":100}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	state.Signals = &StandardSignals{
		Prompt:       resolution.InputTokenLimit(),
		Completion:   resolution.OutputTokenLimit(),
		CacheWrite1h: resolution.InputTokenLimit(),
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover worst-case 1h cache write: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
}

func TestAnthropicHoldCoversDefaultFiveMinuteCacheWrite(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"anthropic-claude-sonnet-4-6","input":[{"role":"user","content":[{"type":"input_text","text":"hello","cache_control":{"type":"ephemeral"}}]}],"max_output_tokens":100}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite5mInputTokens) == nil {
		t.Fatalf("expected requested cache_control to reserve 5m cache write, got %#v", state.Hold.Meters)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens) != nil {
		t.Fatalf("did not expect 1h cache write hold without ttl 1h, got %#v", state.Hold.Meters)
	}
	state.Signals = &StandardSignals{
		Prompt:       resolution.InputTokenLimit(),
		Completion:   resolution.OutputTokenLimit(),
		CacheWrite5m: resolution.InputTokenLimit(),
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover default 5m cache write: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
}

// An OpenAI request's hold prices the cache writes that it can make: a 12-hour write only where the
// request asks for one and the deployment writes it, and no write in the explicit mode without a
// breakpoint.
func TestOpenAIHoldPricesTheCacheWritesThatTheRequestCanMake(t *testing.T) {
	const luna, sol = `{"model":"provider:openai gpt-5.6-luna",`, `{"model":"provider:openai gpt-5.6-sol",`
	marked := func(ttl string) string {
		return `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"` + ttl + `}}]}]`
	}
	for _, test := range []struct{ name, path, body, want string }{
		{"the default lifetime", "/v1/responses", luna + `"input":"hi"}`, billing.MeterCacheWriteInputTokens},
		{"12 hours", "/v1/responses", luna + `"input":"hi","prompt_cache_options":{"ttl":"12h"}}`, billing.MeterCacheWrite12hInputTokens},
		{"a 12-hour breakpoint", "/v1/responses", luna + marked(`,"ttl":"12h"`) + `,"prompt_cache_options":{"mode":"explicit"}}`, billing.MeterCacheWrite12hInputTokens},
		{"a breakpoint under 12 hours", "/v1/responses", luna + marked(``) + `,"prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`, billing.MeterCacheWrite12hInputTokens},
		{"a 30-minute breakpoint under 12 hours", "/v1/responses", luna + marked(`,"ttl":"30m"`) + `,"prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`, billing.MeterCacheWriteInputTokens},
		{"the explicit mode without a breakpoint", "/v1/responses", luna + `"input":"hi","prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`, ""},
		{"12 hours on Chat Completions", "/v1/chat/completions", luna + `"messages":[{"role":"user","content":"hi"}],"prompt_cache_options":{"ttl":"12h"}}`, billing.MeterCacheWriteInputTokens},
		{"12 hours that the catalog does not price", "/v1/responses", sol + `"input":"hi","prompt_cache_options":{"ttl":"12h"}}`, billing.MeterCacheWriteInputTokens},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: test.path, Body: []byte(test.body)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			for _, meter := range []string{billing.MeterCacheWriteInputTokens, billing.MeterCacheWrite12hInputTokens} {
				if held := findMeterEstimate(state.Hold.Meters, meter) != nil; held != (meter == test.want) {
					t.Fatalf("hold holds %s: %t, want the hold to price %q: %#v", meter, held, test.want, state.Hold.Meters)
				}
			}
			if test.want == "" {
				return
			}
			signals := &StandardSignals{Prompt: resolution.InputTokenLimit(), Completion: resolution.OutputTokenLimit()}
			if test.want == billing.MeterCacheWrite12hInputTokens {
				signals.CacheWrite12h = signals.Prompt
			} else {
				signals.CacheWrite = signals.Prompt
			}
			state.Signals = signals
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold %s does not cover %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}

func TestAnthropicHoldCoversToolSystemPromptOverhead(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":"required","max_completion_tokens":16}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	expectedInput := big.NewInt(int64(resolution.InputTokenLimit())).String()
	inputMeter := findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens)
	if inputMeter == nil || inputMeter.Quantity != expectedInput {
		t.Fatalf("expected one compacted Anthropic input hold of %s, got %#v", expectedInput, state.Hold.Meters)
	}
	inputCount, _ := strconv.ParseInt(expectedInput, 10, 64)
	if want := (HeldTokens{Input: inputCount, Output: int64(resolution.OutputTokenLimit())}); state.Hold.ReservedTokens != want {
		t.Fatalf("token hold %+v, want %+v", state.Hold.ReservedTokens, want)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens) != nil || findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite5mInputTokens) != nil {
		t.Fatalf("did not expect cache write hold meter without cache_control, got %#v", state.Hold.Meters)
	}

	state.Signals = &StandardSignals{
		Prompt:     resolution.InputTokenLimit(),
		Completion: resolution.OutputTokenLimit(),
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover Anthropic tool overhead final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
}

func TestAnthropicHoldCoversCombinedFastUSCacheAndHostedToolPricing(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:anthropic anthropic-claude-opus-5-fast-us","input":[{"role":"user","content":[{"type":"input_text","text":"hello","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],"tools":[{"type":"web_search_20250305","name":"web_search"}],"max_tool_calls":2,"max_output_tokens":16}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if resolution.Deployment.Upstream.InferenceGeo != "us" || !strings.Contains(resolution.Deployment.ID, "fast") {
		t.Fatalf("expected fast US deployment, got %#v", resolution.Deployment)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	state.Signals = &StandardSignals{
		Prompt:       resolution.InputTokenLimit(),
		Completion:   resolution.OutputTokenLimit(),
		CacheWrite1h: resolution.InputTokenLimit(),
		WebSearch:    2,
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover combined fast US cache/tool final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens) == nil {
		t.Fatalf("expected 1h cache write hold meter, got %#v", state.Hold.Meters)
	}
	if findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls) == nil {
		t.Fatalf("expected hosted web-search final meter, got %#v", state.FinalMeters)
	}
}

func TestSignalsFromUsageMapsSplitCacheWriteDetails(t *testing.T) {
	usage := &schemas.BifrostLLMUsage{
		PromptTokens:     1000,
		CompletionTokens: 20,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{
			CachedReadTokens: 100,
			CachedWriteTokenDetails: &schemas.ChatCachedWriteTokenDetails{
				CachedWriteTokens5m: 200,
				CachedWriteTokens1h: 300,
			},
		},
	}
	signals := signalsFromUsage(usage)
	if signals == nil {
		t.Fatal("expected signals")
	}
	if signals.Prompt != 1000 || signals.Completion != 20 || signals.Cached != 100 || signals.CacheWrite5m != 200 || signals.CacheWrite1h != 300 {
		t.Fatalf("unexpected cache signal mapping: %#v", signals)
	}
}

func TestSignalsFromUsageFallbackIncludesSplitCacheWriteDetails(t *testing.T) {
	usage := &schemas.BifrostLLMUsage{
		CompletionTokens: 20,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{
			TextTokens:       400,
			CachedReadTokens: 100,
			CachedWriteTokenDetails: &schemas.ChatCachedWriteTokenDetails{
				CachedWriteTokens5m: 200,
				CachedWriteTokens1h: 300,
			},
		},
	}
	signals := signalsFromUsage(usage)
	if signals == nil {
		t.Fatal("expected signals")
	}
	if signals.Prompt != 1000 || signals.Completion != 20 || signals.Cached != 100 || signals.CacheWrite5m != 200 || signals.CacheWrite1h != 300 {
		t.Fatalf("unexpected split cache-write fallback mapping: %#v", signals)
	}
}

func TestSignalsFromUsageKeepsProviderUnspecifiedCacheWritesGeneric(t *testing.T) {
	usage := &schemas.BifrostLLMUsage{
		PromptTokens:     1000,
		CompletionTokens: 20,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{
			CachedWriteTokens: 200,
		},
	}
	signals := signalsFromUsage(usage)
	if signals == nil {
		t.Fatal("expected signals")
	}
	if signals.CacheWrite != 200 || signals.CacheWrite5m != 0 || signals.CacheWrite1h != 0 {
		t.Fatalf("expected unspecified cache write tokens to remain generic, got %#v", signals)
	}
}

func referenceCostPerMillion(quantity int, rate uint64) *money.USD {
	if quantity <= 0 || rate == 0 {
		return new(money.USD)
	}
	exact := new(big.Rat).SetInt(new(big.Int).SetUint64(rate))
	exact.Mul(exact, new(big.Rat).SetFrac64(int64(quantity), billing.MillionTokens))
	return mustMoney(exact.FloatString(36))
}

func mustMoney(value string) *money.USD {
	result, err := money.Parse(value)
	if err != nil {
		panic(err)
	}
	return result
}

func tokenHoldCapacity(state *State, input bool) (int, bool) {
	if state == nil || len(state.Hold.Meters) == 0 {
		return 0, false
	}
	total := 0
	found := false
	for _, meter := range state.Hold.Meters {
		if !meter.HoldRequired || input != isInputTokenMeter(meter.MeterKey) {
			continue
		}
		if !input && !isOutputTokenMeter(meter.MeterKey) {
			continue
		}
		quantity, err := strconv.Atoi(meter.Quantity)
		if err != nil || quantity < 0 {
			return 0, true
		}
		var ok bool
		total, ok = addTokenCounts(total, quantity)
		if !ok {
			return 0, true
		}
		found = true
	}
	return total, found
}

func TestMissingRootErrorNamesTheLabels(t *testing.T) {
	public := PublicBillingErrorFor(&customerkey.MissingError{Labels: []string{"billing", "prod"}})
	if public.StatusCode != 400 || public.Code != "encryption_key_required" || public.Message != "Send the encryption keys labeled billing, prod with the request" {
		t.Fatalf("public error = %+v", public)
	}
}
