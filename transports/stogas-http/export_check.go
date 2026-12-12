package stogashttp

import (
	"errors"
	"net/http"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
)

// exportTestPath sends a test record to the export destinations of one policy that the request
// holds, saved or not. The caller sends the grant that Control signed for it as its API key, and
// in encryption_keys the keys of the export settings that the policy encrypts.
const exportTestPath = "/v1/policies/test-export"

// exportTestModel names the model of a test record, which no catalog lists.
const exportTestModel = "stogas-test"

// The bodies of a test record, for destinations that take bodies. They follow Chat Completions,
// as the record's interface says.
var (
	exportTestRequest  = []byte(`{"model":"` + exportTestModel + `","messages":[{"role":"user","content":"This is a test record from Stogas."}]}`)
	exportTestResponse = []byte(`{"id":"stogas-test","object":"chat.completion","model":"` + exportTestModel + `","choices":[{"index":0,"message":{"role":"assistant","content":"Your export destination received it."},"finish_reason":"stop"}]}`)
)

// exportTest answers a test: each destination's result in the policy's order, and the rules whose
// export settings no sent key opened, with no rule for the policy's own.
type exportTest struct {
	Destinations []exportTestResult `json:"destinations"`
	Untested     []exportTestRule   `json:"untested"`
}

// exportTestResult names a destination by where the policy lists it, never by its URL, which the
// policy may encrypt. It holds the receiver's status or the reason it gave none, and never the
// receiver's answer, so that a test reads nothing from an address that the caller cannot reach.
type exportTestResult struct {
	Rule   string `json:"rule,omitempty"`
	Index  int    `json:"index"`
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

type exportTestRule struct {
	Rule string `json:"rule,omitempty"`
}

func (s *Server) testExport(ctx *requestContext) {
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
	if s.runtime == nil || s.runtime.Billing() == nil || credential.ExportTest == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	organizationID := credential.ExportTest.OrganizationID
	ticket, ok := s.enterShare(ctx, organizationID)
	if !ok {
		return
	}
	defer ticket.leave()
	started := time.Now()
	listed, closed, err := s.runtime.Billing().PolicyExports(fields["policy"], organizationID, keys)
	ticket.chargeSince(started)
	if err != nil {
		if errors.Is(err, customerkey.ErrKey) || errors.Is(err, billing.ErrGatewayUnavailable) {
			s.writeBillingError(ctx, err)
			return
		}
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_policy", "message": invalidPolicyMessage(err, len(keys) > 0), "type": "invalid_request_error"}})
		return
	}
	result := exportTest{Destinations: make([]exportTestResult, len(listed)), Untested: make([]exportTestRule, len(closed))}
	for i, rule := range closed {
		result.Untested[i].Rule = rule
	}
	if len(listed) == 0 {
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	id, err := inferenceRequestID(ctx)
	if err != nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	destinations := make([]exportconfig.Destination, len(listed))
	for i, entry := range listed {
		destinations[i] = entry.Destination
		result.Destinations[i] = exportTestResult{Rule: entry.Rule, Index: entry.Index}
	}
	stamp := started.UTC().Format("2006-01-02T15:04:05.000Z")
	zero := billing.ZeroChargeUSD
	// The record has the fields of a request's, so that a receiver reads it as it will read
	// those, and describes no request: no key, provider or usage.
	sent, err := s.exports.Test(ctx.request.Context(), destinations, exporter.TestRecord{
		RequestID: id, Model: exportTestModel, Request: exportTestRequest, Response: exportTestResponse,
		Event: billing.RequestEvent{
			SchemaVersion: billing.RequestLogSchemaVersion,
			RequestID:     id, CreatedAt: stamp, LastRequestAt: stamp, RequestCount: 1,
			MemberID: credential.ExportTest.ActorUserID, OrganizationID: organizationID,
			Interface: catalog.RouteChat.Interface(), Transport: ctx.transport(), KeyExchange: ctx.keyExchange(),
			ClientCountry: location.Unknown,
			Metadata:      map[string]string{}, EncryptionKeyIDs: []string{}, MissingEncryptionKeyIDs: []string{},
			ReportOnlyRefusals: []billing.ReportOnlyRefusal{}, ProviderAttempts: []billing.ProviderAttempt{},
			Usage: billing.RequestUsage{Meters: billing.EventMeters{}, UpstreamCostUSD: zero, BilledCostUSD: zero,
				CacheReadSavingsUSD: &zero, CacheWriteOverheadUSD: &zero},
			NodeID: s.nodeID(), GatewayVersion: stogas.GatewayVersion,
		},
	})
	if err != nil {
		if errors.Is(err, exporter.ErrTestCapacity) {
			s.writeRequestMemoryCapacity(ctx)
			return
		}
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	for i, outcome := range sent {
		result.Destinations[i].Status, result.Destinations[i].Error = outcome.Status, outcome.Error
	}
	s.writeJSON(ctx, http.StatusOK, result)
}
