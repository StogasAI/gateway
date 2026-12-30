package stogashttp

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/bytedance/sonic"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// dryRunHeader asks for the provider bodies of a request instead of its reply, as a structured
// field boolean (RFC 9651): ?1 for a dry run and ?0 for a request.
const dryRunHeader = "Stogas-Dry-Run"

var errDryRunHeader = catalog.APIError{
	Code: "invalid_request", StatusCode: http.StatusBadRequest, Type: "invalid_request_error",
	Message: "Send Stogas-Dry-Run once, as ?1 for a dry run or ?0 for a request",
}

// dryRunRequested reads the Stogas-Dry-Run header.
func dryRunRequested(header http.Header) (bool, error) {
	values := header.Values(dryRunHeader)
	switch {
	case len(values) == 0:
		return false, nil
	case len(values) > 1:
		return false, errDryRunHeader
	case values[0] == "?1":
		return true, nil
	case values[0] == "?0":
		return false, nil
	}
	return false, errDryRunHeader
}

// dryRunCall is one pair of a dry run: the body and headers that its provider call would send, or
// the error that would leave the pair out. Byok names the customer's credential, as an attempt in
// the request log does, and is null for Stogas's own.
type dryRunCall struct {
	Deployment string              `json:"deployment"`
	Provider   string              `json:"provider"`
	Byok       *string             `json:"byok"`
	Body       json.RawMessage     `json:"body,omitempty"`
	Headers    map[string][]string `json:"headers,omitempty"`
	// DroppedParams names what the body lacks of the request, and CappedParams what a policy's cap lowered in it, as
	// an attempt in the request log does. DroppedFields are the first of the tools, tool settings and unknown fields that
	// tools, tool_settings and unknown_fields among them stand for, which no log names.
	DroppedParams []string `json:"dropped_params,omitzero"`
	DroppedFields []string `json:"dropped_fields,omitzero"`
	CappedParams  []string `json:"capped_params,omitzero"`
	Error         any      `json:"error,omitempty"`
}

// dryRun answers with the body of each provider call that the request can make: every pair that
// its fallbacks reach after some run of failures, in routing order. Each pair runs the steps of a
// call up to its body, so policies, routing, redaction and the provider's conversion all apply.
// It places no hold, applies no credential and calls no provider, so nothing is billed and no
// request is logged.
//
// A dry run passes the admission of a request up to its hold: the address and local request
// allowances and the CPU share, like token counting and policy simulation, which also work
// without a hold. A request prepares one pair for the request of the local rate that it took, so
// each further pair of a dry run takes one more, and the list ends with the refusal when none is
// left.
//
// A call's headers are those that the request itself adds, such as anthropic-beta values: the
// gateway adds a credential's sign-in, account and address only after a hold, which a dry run never
// reaches, so neither do they.
func (s *Server) dryRun(ctx *requestContext, run *providerRun, first *catalog.ResolvedRequest) {
	defer run.cancel()
	defer run.releasePlan()
	writer := boundedResponse(ctx, padJSON)
	ctx.writer.Header().Set("Content-Type", "application/json")
	ctx.writer.Header().Set("Cache-Control", "no-store")
	ctx.writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte(`{"object":"dry_run","calls":[`))
	first.TakeEveryPair()
	resolution, separator := first, ""
	for resolution != nil {
		// Each write gave up the request's place. The answer has begun, so a caller that left only
		// ends it.
		if run.share.resume() != nil {
			break
		}
		err := run.accountPolicyMemory()
		if err == nil && separator != "" {
			if refusal := s.runtime.Billing().AdmitPreparation(run.credential.Claims, run.credential.Token); refusal != nil {
				err = billingFailure{refusal}
			}
		}
		var call dryRunCall
		if err == nil {
			call, err = s.dryRunCall(run, resolution)
		}
		if call.Deployment == "" {
			call = dryRunCall{Deployment: resolution.Deployment.ID, Provider: string(resolution.Provider)}
		}
		if err != nil {
			call = dryRunCall{Deployment: call.Deployment, Provider: call.Provider, Byok: call.Byok, Error: localErrorResponse(err).payload["error"]}
		}
		data, encodeErr := sonic.Marshal(call)
		run.finishPreprocessing()
		if encodeErr != nil {
			break
		}
		data = append([]byte(separator), data...)
		_, _ = writer.Write(data)
		clear(data)
		separator = ","
		if err != nil && stopsRequest(err) {
			break
		}
		if run.share.resume() != nil {
			break
		}
		run.finishPreprocessing = s.beginWork(run.share, run.bodyBytes)
		if resolution, err = run.plan.NextPair(err, catalog.AccountFailure); err != nil {
			resolution = nil
		}
	}
	run.finishPreprocessing()
	_, _ = writer.Write([]byte(`]}`))
}

// dryRunCall prepares one pair's provider body as bind does.
func (s *Server) dryRunCall(run *providerRun, resolution *catalog.ResolvedRequest) (dryRunCall, error) {
	call := dryRunCall{Deployment: resolution.Deployment.ID, Provider: string(resolution.Provider)}
	if id := run.keyConfig.CustomerCredentialID(string(resolution.Provider), resolution.CredentialIndex); id != "" {
		call.Byok = &id
	}
	pair := &providerPair{ctx: schemas.NewBifrostContext(run.request, schemas.NoDeadline)}
	defer pair.ctx.Cancel()
	pair.ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	run.state.Pair = stogas.NewPair(resolution, stogas.AdapterFor(resolution.Provider))
	run.state.PreparedCredential, run.prepared = run.prepared, nil
	defer func() {
		run.state.PreparedCredential.Clear()
		run.state.PreparedCredential = nil
	}()
	// The answer carries what preparation writes, and preparation reads no secret, so the secret is
	// gone before it starts and no step can copy it into the answer.
	if prepared := run.state.PreparedCredential; prepared != nil {
		prepared.Secret = ""
	}
	if _, err := run.prepareBody(pair, resolution); err != nil {
		return call, err
	}
	body, _ := providerutils.PreparedRequestBody(pair.ctx)
	// The spaces that pad it are no part of what the provider reads.
	call.Body = bytes.TrimRight(body, " ")
	// A call that goes whole and as the client sent it says so with empty lists.
	call.DroppedParams, call.CappedParams = append([]string{}, resolution.DroppedParams()...), append([]string{}, resolution.CappedParams()...)
	call.DroppedFields = append([]string{}, resolution.DroppedFields()...)
	if headers, ok := pair.ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); ok && len(headers) > 0 {
		call.Headers = headers
	}
	return call, nil
}
