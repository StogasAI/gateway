package stogashttp

import (
	"errors"
	"net/http"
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
// sent key opened.
type pluginTest struct {
	Results  []pluginTestResult `json:"results"`
	Untested []pluginTestPlace  `json:"untested"`
}

// pluginTestPlace names a plugin in the rule, or in the policy itself without one.
type pluginTestPlace struct {
	Plugin string `json:"plugin"`
	Rule   string `json:"rule,omitempty"`
}

// pluginTestResult names a receiver by where the policy lists it, never by its URL, which the
// policy may encrypt. It holds the receiver's status or the reason it gave none, and never the
// rest of its answer, so that a test reads nothing from an address that the caller cannot reach.
// Allowed is what a screening service decided, and is absent when its answer decides nothing.
type pluginTestResult struct {
	pluginTestPlace
	Index   int    `json:"index"`
	Status  int    `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
	Allowed *bool  `json:"allowed,omitempty"`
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
	result := pluginTest{Results: make([]pluginTestResult, len(receivers)), Untested: make([]pluginTestPlace, len(closed))}
	for i, plugin := range closed {
		result.Untested[i] = pluginTestPlace{Plugin: plugin.Plugin, Rule: plugin.Rule}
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
		result.Results[i] = pluginTestResult{pluginTestPlace: pluginTestPlace{Plugin: receiver.Plugin, Rule: receiver.Rule}, Index: receiver.Index}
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
			s.writeRequestMemoryCapacity(ctx)
			return
		}
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	for i, outcome := range sent {
		at := &result.Results[exported[i]]
		at.Status, at.Error = outcome.Status, outcome.Error
	}
	for i, outcome := range asked {
		at := &result.Results[screened[i]]
		at.Status, at.Error, at.Allowed = outcome.Status, outcome.Error, outcome.Allowed
	}
	s.writeJSON(ctx, http.StatusOK, result)
}
