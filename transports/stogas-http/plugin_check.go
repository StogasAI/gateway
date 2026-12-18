package stogashttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// pluginTestPath tests what one policy sends outside the gateway: each export destination gets a
// test record, and each screening service is asked about a test request. The request holds the
// policy, saved or not. The caller sends the grant that Control signed for it as its API key, and
// in encryption_keys the keys of the settings that the policy encrypts.
const pluginTestPath = "/v1/policies/test-plugins"

// pluginTestModel names the model of a test, which no catalog lists.
const pluginTestModel = "stogas-test"

// The bodies of a test, for receivers that take bodies. They follow Chat Completions, as the
// test's interface says.
var (
	pluginTestRequest  = []byte(`{"model":"` + pluginTestModel + `","messages":[{"role":"user","content":"This is a test from Stogas."}]}`)
	pluginTestResponse = []byte(`{"id":"stogas-test","object":"chat.completion","model":"` + pluginTestModel + `","choices":[{"index":0,"message":{"role":"assistant","content":"Your export destination received it."},"finish_reason":"stop"}]}`)
)

// pluginTest answers a test: each receiver's result in the policy's order, and the plugins that no
// sent key opened. Each says in Name what it is and in Message what happened, in the words that the
// dashboard and the CLI show as they are, so that no client decides again what an answer means.
type pluginTest struct {
	Results  []pluginTestResult   `json:"results"`
	Untested []pluginTestUntested `json:"untested"`
}

// pluginTestPlace names a plugin in the rule, or in the policy itself without one.
type pluginTestPlace struct {
	Plugin string `json:"plugin"`
	Rule   string `json:"rule,omitempty"`
}

// named names what the place holds: `Destination 2`, or `Rule "eu", destination 2` in a rule.
func (p pluginTestPlace) named(what string) string {
	if p.Rule == "" {
		return strings.ToUpper(what[:1]) + what[1:]
	}
	return `Rule "` + p.Rule + `", ` + what
}

type pluginTestUntested struct {
	pluginTestPlace
	Name    string `json:"name"`
	Message string `json:"message"`
}

// pluginTestResult names a receiver by where the policy lists it, never by its URL, which the
// policy may encrypt and which often holds a credential. It holds the receiver's status or the
// reason it gave none, and never the rest of its answer, so that a test reads nothing from an
// address that the caller cannot reach. Allowed is what a screening service decided, and is absent
// when its answer decides nothing. Passed says whether the receiver works: a destination took the
// record, or a service allowed or refused the request.
type pluginTestResult struct {
	pluginTestPlace
	Index   int    `json:"index"`
	Name    string `json:"name"`
	Status  int    `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
	Allowed *bool  `json:"allowed,omitempty"`
	Passed  bool   `json:"passed"`
	Message string `json:"message"`
}

// pluginTestUntestedMessage says why a plugin got no test.
const pluginTestUntestedMessage = "Not tested, because the test has no key for its encrypted settings"

// describe sets whether the receiver passed and what it did. waited is how long the gateway
// waited for its answer.
func (r *pluginTestResult) describe(waited time.Duration) {
	switch {
	case r.Allowed != nil && *r.Allowed:
		r.Passed, r.Message = true, fmt.Sprintf("Allowed the test request (%d)", r.Status)
	case r.Allowed != nil:
		r.Passed, r.Message = true, fmt.Sprintf("Refused the test request (%d)", r.Status)
	case r.Status >= 300 && r.Status < 400:
		r.Message = fmt.Sprintf("Redirected (%d). Use the URL that it redirects to.", r.Status)
	case r.Status != 0 && r.Plugin == billing.PluginScreening:
		r.Message = fmt.Sprintf("Answered %d without allowing or refusing the test request", r.Status)
	case r.Status >= 200 && r.Status < 300:
		r.Passed, r.Message = true, fmt.Sprintf("Accepted (%d)", r.Status)
	case r.Status != 0:
		r.Message = fmt.Sprintf("Refused (%d)", r.Status)
	default:
		r.Message = pluginTestFailure(r.Error, waited)
	}
}

// pluginTestFailure says why a receiver gave no status. A class that a later client does not know
// reads as a failure to connect.
func pluginTestFailure(class string, waited time.Duration) string {
	switch class {
	case webhookclient.FailureDNS:
		return "Host not found"
	case webhookclient.FailureAddress:
		return "Host address is not public"
	case webhookclient.FailureTLS:
		return "TLS handshake failed"
	case webhookclient.FailureTimeout:
		if seconds := int(waited / time.Second); seconds != 1 {
			return fmt.Sprintf("No answer within %d seconds", seconds)
		}
		return "No answer within 1 second"
	case exporter.TestErrorCredentials:
		return "AWS refused the role. Check its trust policy."
	default:
		return "Connection failed"
	}
}

func (s *Server) testPlugins(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if ctx.request.URL.RawQuery != "" {
		s.writeCatalogError(ctx, catalog.ErrInvalidJSON)
		return
	}
	fields, err := catalog.DecodeRequestBody(ctx.body, ctx.memory.admitJSON)
	if err != nil {
		if errors.Is(err, errRequestMemoryCapacity) {
			s.writeRequestMemoryCapacity(ctx)
			return
		}
		s.writeCatalogError(ctx, err)
		return
	}
	keys, err := takeEncryptionKeys(fields)
	if err != nil {
		s.writeBillingError(ctx, err)
		return
	}
	defer keys.Clear()
	if len(fields) != 1 || fields["policy"] == nil {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_policy", "message": "Provide policy as one policy object", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil || credential.PluginTest == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	organizationID := credential.PluginTest.OrganizationID
	ticket, ok := s.enterShare(ctx, organizationID)
	if !ok {
		return
	}
	defer ticket.leave()
	started := time.Now()
	receivers, closed, err := s.runtime.Billing().PolicyReceivers(fields["policy"], organizationID, keys)
	ticket.chargeSince(started)
	if err != nil {
		if errors.Is(err, customerkey.ErrKey) || errors.Is(err, billing.ErrGatewayUnavailable) {
			s.writeBillingError(ctx, err)
			return
		}
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_policy", "message": invalidPolicyMessage(err, len(keys) > 0), "type": "invalid_request_error"}})
		return
	}
	result := pluginTest{Results: make([]pluginTestResult, len(receivers)), Untested: make([]pluginTestUntested, len(closed))}
	for i, plugin := range closed {
		place := pluginTestPlace{Plugin: plugin.Plugin, Rule: plugin.Rule}
		result.Untested[i] = pluginTestUntested{place, place.named(plugin.Plugin), pluginTestUntestedMessage}
	}
	if len(receivers) == 0 {
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	id, err := inferenceRequestID(ctx)
	if err != nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	var destinations []exportconfig.Destination
	var services []screeningconfig.Service
	// The places of the destinations and of the services in the results.
	var exported, screened []int
	for i, receiver := range receivers {
		place, noun := pluginTestPlace{Plugin: receiver.Plugin, Rule: receiver.Rule}, "destination"
		if receiver.Plugin == billing.PluginScreening {
			noun = "service"
		}
		result.Results[i] = pluginTestResult{pluginTestPlace: place, Index: receiver.Index, Name: place.named(fmt.Sprintf("%s %d", noun, receiver.Index+1))}
		if receiver.Plugin == billing.PluginScreening {
			services, screened = append(services, receiver.Service), append(screened, i)
		} else {
			destinations, exported = append(destinations, receiver.Destination), append(exported, i)
		}
	}
	stamp := billing.RecordTime(started)
	zero := billing.ZeroChargeUSD
	var sent []exporter.TestResult
	var asked []screening.TestResult
	var sendErr, askErr error
	var tests sync.WaitGroup
	if len(destinations) > 0 {
		// The record has the fields of a request's, so that a receiver reads it as it will read
		// those, and describes no request: no key, provider or usage.
		record := exporter.TestRecord{
			RequestID: id, Model: pluginTestModel, Request: pluginTestRequest, Response: pluginTestResponse,
			Event: billing.RequestEvent{
				SchemaVersion: billing.RequestLogSchemaVersion,
				RequestID:     id, CreatedAt: stamp, LastRequestAt: stamp, RequestCount: 1,
				MemberID: credential.PluginTest.ActorUserID, OrganizationID: organizationID,
				Interface: catalog.RouteChat.Interface(), Transport: ctx.transport(), KeyExchange: ctx.keyExchange(),
				ClientCountry: location.Unknown,
				Metadata:      map[string]string{}, EncryptionKeyIDs: []string{}, MissingEncryptionKeyIDs: []string{},
				ReportOnlyRefusals: []billing.ReportOnlyRefusal{}, ProviderAttempts: []billing.ProviderAttempt{},
				Usage: billing.RequestUsage{Meters: billing.EventMeters{}, UpstreamCostUSD: zero, BilledCostUSD: zero,
					CacheReadSavingsUSD: &zero, CacheWriteOverheadUSD: &zero},
				NodeID: s.nodeID(), GatewayVersion: stogas.GatewayVersion,
			},
		}
		tests.Go(func() { sent, sendErr = s.exports.Test(ctx.request.Context(), destinations, record) })
	}
	if len(services) > 0 {
		facts := screening.Facts{
			RequestID: id, CreatedAt: stamp, OrganizationID: organizationID, MemberID: credential.PluginTest.ActorUserID,
			Interface: catalog.RouteChat.Interface(), Model: pluginTestModel,
			Transport: ctx.transport(), KeyExchange: ctx.keyExchange(), ClientCountry: location.Unknown,
		}
		tests.Go(func() {
			asked, askErr = screening.Test(ctx.request.Context(), s.screening, services, facts, pluginTestRequest)
		})
	}
	tests.Wait()
	if err := errors.Join(sendErr, askErr); err != nil {
		if errors.Is(err, webhookclient.ErrMemory) {
			s.writeLocalError(ctx, errRequestMemoryCapacity)
			return
		}
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	for i, outcome := range sent {
		at := &result.Results[exported[i]]
		at.Status, at.Error = outcome.Status, outcome.Error
		at.describe(exporter.AttemptTimeout)
	}
	for i, outcome := range asked {
		at := &result.Results[screened[i]]
		at.Status, at.Error, at.Allowed = outcome.Status, outcome.Error, outcome.Allowed
		at.describe(services[i].Timeout())
	}
	s.writeJSON(ctx, http.StatusOK, result)
}
