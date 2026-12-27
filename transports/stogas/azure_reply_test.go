package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

func TestAzureServedOtherReadsOnlyAzuresOwnForm(t *testing.T) {
	// Claude names the date of its snapshot, although Azure lists the version as 2.
	var claude struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(exchange(t, providerCapture(t, "azure/claude-snapshot-name"), "a short answer").Response.Body, &claude); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, version, served string
		want                  bool
	}{
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-sol-2026-07-09", false},
		{"gpt-5.6-sol", "2026-07-09", " GPT-5.6-Sol-2026-07-09 ", false},
		{"DeepSeek-V4-Flash", "2026-04-23", "deepseek-v4-flash-2026-04-23", false},
		{"gpt-oss-120b", "1", "gpt-oss-120b-1", false},
		// Azure upgraded the deployment's version in place.
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-sol-2026-09-22", true},
		{"gpt-oss-120b", "1", "gpt-oss-120b-2", true},
		// Another model runs under the deployment's name, cataloged or not.
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-terra-2026-07-09", true},
		{"gpt-oss-120b", "1", "gpt-4o-2024-08-06", true},
		{"claude-haiku-5-5", "2026-10-26", "claude-opus-4-8", true},
		{"claude-haiku-4-5", "2", claude.Model, false},
		{"claude-haiku-4-5", "20251001", claude.Model, false},
		{"claude-haiku-4-5", "20251101", claude.Model, true},
		{"claude-opus-4-5", "2", claude.Model, true},
		// A reply that names no model, or the model without a version as Claude's does, proves
		// nothing, and neither does a name in a form that Azure does not use today.
		{"gpt-5.6-sol", "2026-07-09", "", false},
		{"claude-haiku-5-5", "2026-10-26", "claude-haiku-5-5", false},
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-sol", false},
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-terra", false},
		{"gpt-5.6-sol", "2026-07-09", "customer-deployment", false},
		{"gpt-5.6-sol", "2026-07-09", "gpt-5.6-sol@latest", false},
	} {
		if got := azureServedOther(test.name, test.version, test.served); got != test.want {
			t.Errorf("%s %s served as %q: other = %v, want %v", test.name, test.version, test.served, got, test.want)
		}
	}
}

// The catalog chain of the target's deployment, which a request holds.
const azureHeldChain = "sha512:a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2a7a2"

func azureReplyState(binding *billing.AzureBinding, served string) *State {
	resolution := azureTestResolution()
	resolution.Deployment.ChainHash = azureHeldChain
	state := &State{Pair: Pair{
		Authorization: &billing.Authorization{AzureBinding: binding, OrganizationID: testOrganizationID, RequestID: "request", CreatedAt: time.Now().UTC()},
		Resolution:    resolution,
	}, StartedAt: time.Now().UTC(), UpstreamCostUSD: "0", RequestType: string(schemas.ChatCompletionRequest)}
	state.setProviderAttemptUpstream(state.beginProviderAttempt(time.Now().UTC()), billing.UpstreamRecord{Model: served})
	return state
}

// A customer's Azure deployment answers under the name that its owner gave it. The client reads the model of the
// catalog there, and the served one where the header proves that the target runs another.
func TestAnAzureReplyNamesTheModelThatRan(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for served, want := range map[string]string{
			"":                         "openai/gpt-5.6-sol",
			"gpt-5.6-sol-2026-07-09":   "openai/gpt-5.6-sol",
			"customer-deployment":      "openai/gpt-5.6-sol",
			"gpt-5.6-sol-2026-09-22":   "gpt-5.6-sol-2026-09-22",
			"gpt-5.6-terra-2026-07-09": "gpt-5.6-terra-2026-07-09",
		} {
			binding := azureTestBinding()
			state := azureReplyState(&binding, served)
			state.Resolution.Deployment.ModelID = "openai/gpt-5.6-sol"
			var err error
			if stream {
				chunk := validChatProviderChunk("chatcmpl_azure", true)
				chunk.Model = "customer-deployment"
				err = (DefaultAdapter{}).IngestChunk(state, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk})
			} else {
				reply := validUnaryChatProviderResponse()
				reply.Model = "customer-deployment"
				err = (DefaultAdapter{}).IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil)
			}
			if err != nil || state.ServedModel() != want {
				t.Errorf("stream %t: a reply that %q served names %q, want %q: %v", stream, served, state.ServedModel(), want, err)
			}
		}
	}
}

// A reply that names another version stops the request's own target, once for the requests in
// flight on it, and the request still settles. A stop that fails is written by the next reply.
func TestFinalizeStateStopsAnAzureTargetWhoseReplyNamesAnotherModel(t *testing.T) {
	binding := azureTestBinding()
	binding.ID = "019a0000-0000-7000-8000-00000000000a"
	// The gateway remembers a stopped target for its lifetime, which a repeated test shares.
	t.Cleanup(func() { stoppedAzureTargets.release(binding.ID) })
	authorizer := &fakeBillingAuthorizer{stops: make(chan [3]string, 8)}
	wait := func() [3]string {
		t.Helper()
		select {
		case stop := <-authorizer.stops:
			return stop
		case <-time.After(5 * time.Second):
			t.Fatal("no stop was written")
			return [3]string{}
		}
	}
	none := func(reason string) {
		t.Helper()
		select {
		case stop := <-authorizer.stops:
			t.Fatalf("%s: stopped %v", reason, stop)
		case <-time.After(50 * time.Millisecond):
		}
	}

	FinalizeState(context.Background(), authorizer, azureReplyState(&binding, "gpt-5.6-sol-2026-07-09"))
	none("the declared model served")
	unnamed := azureReplyState(&binding, "")
	FinalizeState(context.Background(), authorizer, unnamed)
	none("the reply named no model")

	for range 3 {
		FinalizeState(context.Background(), authorizer, azureReplyState(&binding, "gpt-5.6-sol-2026-09-22"))
	}
	if stop := wait(); stop != [3]string{testOrganizationID, binding.ID, "gpt-5.6-sol-2026-09-22"} {
		t.Fatalf("stop = %v", stop)
	}
	none("the target had stopped")
	if len(authorizer.finalEvents) != 5 {
		t.Fatalf("%d of 5 requests settled", len(authorizer.finalEvents))
	}
	// A reply cannot retarget a request or raise its price, so the record keeps the deployment and
	// chain that the request held, which state its price and data handling, and names what Azure ran.
	for _, event := range authorizer.finalEvents[2:] {
		attempts := event.ProviderAttempts
		if len(attempts) != 1 || attempts[0].Deployment != "azure-gpt-5.6-sol" ||
			attempts[0].CatalogChainHash != azureHeldChain || attempts[0].ResolvedCatalogChainHash != "" ||
			attempts[0].ProviderModel != "gpt-5.6-sol-2026-09-22" || attempts[0].DataHandling == nil ||
			!slices.Equal(attempts[0].ProviderMismatch, []string{"model"}) {
			t.Fatalf("attempts = %+v", attempts)
		}
	}

	// Another target of the credential is stopped by its own reply only.
	other := azureTestBinding()
	other.ID = "019a0000-0000-7000-8000-00000000000b"
	t.Cleanup(func() { stoppedAzureTargets.release(other.ID) })
	authorizer.stopErr = errors.New("database unavailable")
	FinalizeState(context.Background(), authorizer, azureReplyState(&other, "gpt-5.6-terra-2026-07-09"))
	if stop := wait(); stop[1] != other.ID {
		t.Fatalf("stop = %v", stop)
	}
	authorizer.stopErr = nil
	// The failed write released the target, which the gateway reads after the write ends.
	deadline := time.Now().Add(5 * time.Second)
	for !stoppedAzureTargets.claim(other.ID) {
		if time.Now().After(deadline) {
			t.Fatal("a stop that failed was never tried again")
		}
		time.Sleep(time.Millisecond)
	}
	stoppedAzureTargets.release(other.ID)
	FinalizeState(context.Background(), authorizer, azureReplyState(&other, "gpt-5.6-terra-2026-07-09"))
	if stop := wait(); stop[1] != other.ID || stop[2] != "gpt-5.6-terra-2026-07-09" {
		t.Fatalf("second stop = %v", stop)
	}

	// Stogas's own account has no target to stop, and no other provider's reply is read this way.
	managed := azureReplyState(nil, "gpt-5.6-sol-2026-09-22")
	FinalizeState(context.Background(), authorizer, managed)
	openai := azureReplyState(&binding, "gpt-5.6-sol-2026-09-22")
	openai.Resolution.Provider = schemas.OpenAI
	FinalizeState(context.Background(), authorizer, openai)
	// Azure chooses what runs each model of an Instant project, so its owner declared nothing.
	instant := azureTestBinding()
	instant.ID, instant.DeploymentType = "019a0000-0000-7000-8000-00000000000c", "instant"
	FinalizeState(context.Background(), authorizer, azureReplyState(&instant, "gpt-5.6-sol-2026-09-22"))
	none("no Azure target served")
}

func TestAzureStopsStartAgainAtTheirLimit(t *testing.T) {
	var stops azureStops
	if !stops.claim("a") || stops.claim("a") {
		t.Fatal("a target was claimed twice or never")
	}
	stops.release("a")
	if !stops.claim("a") {
		t.Fatal("a released target stayed claimed")
	}
	for index := range azureStopsLimit * 2 {
		stops.claim(string(rune(index)) + "-target")
	}
	if len(stops.stopped) > azureStopsLimit {
		t.Fatalf("the set holds %d targets", len(stops.stopped))
	}
}
