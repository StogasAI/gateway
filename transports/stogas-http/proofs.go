package stogashttp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
	"net/http"
)

const responseProofErrorCode = "stogas_response_proof_failed"

func responseProofFailure() *schemas.BifrostError {
	statusCode := http.StatusInternalServerError
	errorType := "internal_error"
	allowFallbacks := false
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &statusCode,
		Type:           &errorType,
		AllowFallbacks: &allowFallbacks,
		Error: &schemas.ErrorField{
			Type:    &errorType,
			Code:    schemas.Ptr(responseProofErrorCode),
			Message: "Failed to build confidential response proof",
		},
	}
}

func responseEncodingFailure() *schemas.BifrostError {
	statusCode := http.StatusInternalServerError
	errorType := "internal_error"
	allowFallbacks := false
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &statusCode,
		Type:           &errorType,
		AllowFallbacks: &allowFallbacks,
		Error:          &schemas.ErrorField{Type: &errorType, Code: schemas.Ptr("response_encoding_failed"), Message: "Failed to encode response"},
	}
}

// PrepareFinalState runs before response metadata captures final pricing and
// timing. If encoding or receipt generation then fails,
// discard that event so settlement records failed Stogas processing while
// retaining the provider's independently observed outcome.
func retainResponseFailure(state *stogas.State, failure *schemas.BifrostError) {
	if state == nil {
		return
	}
	state.ProcessingError = failure
	state.FinalEvent = nil
}

// recordCommitments keeps a receipt with the request's export, and the content's
// commitments with the request's log row, which the boot's key also signs. Neither
// holds the salts.
func recordCommitments(state *stogas.State, output *proofhttp.Output) {
	if state == nil {
		return
	}
	if output.JSON != nil {
		state.Export.Metadata(output.Export)
	}
	if state.FinalEvent != nil {
		state.FinalEvent.ReceiptCommitments = &billing.ReceiptCommitments{
			Request:  hex.EncodeToString(output.Commitments[0][:]),
			Response: hex.EncodeToString(output.Commitments[1][:]),
		}
	}
}

func (s *Server) writeInferenceJSON(ctx *requestContext, bifrostCtx *schemas.BifrostContext, state *stogas.State, statusCode int, payload any) {
	data, err := marshalPayload(payload)
	if err != nil {
		failure := responseEncodingFailure()
		retainResponseFailure(state, failure)
		captureExportError(state, failure)
		s.writeError(ctx, http.StatusInternalServerError, map[string]any{
			"error": map[string]any{"message": "Failed to encode response", "type": "internal_error"},
		})
		return
	}
	if _, borrowed := payload.([]byte); !borrowed {
		defer clear(data)
	}
	if state != nil {
		state.Export.Response(data)
	}
	// The record ends the gateway's time here, after the reply's healing, redaction and encoding,
	// and a final price that fails is the caller's failure.
	stogas.PrepareFinalState(state)
	if failure := state.ResponseError(); failure != nil {
		s.writeProviderError(ctx, state, bifrostCtx, failure)
		return
	}
	if wantsCommitments(bifrostCtx) {
		if s.proofs == nil {
			retainResponseFailure(state, responseProofFailure())
			s.writeProofError(ctx)
			return
		}
		input, err := s.proofInput(ctx, bifrostCtx, state, data)
		if err != nil {
			retainResponseFailure(state, responseProofFailure())
			s.writeProofError(ctx)
			return
		}
		output, err := s.proofs.Build(bifrostCtx, input)
		if err != nil {
			retainResponseFailure(state, responseProofFailure())
			s.writeProofError(ctx)
			return
		}
		recordCommitments(state, output)
		if output.JSON != nil {
			data, err = appendStogasReceipt(data, output.JSON)
			defer clear(data)
			if err != nil {
				retainResponseFailure(state, responseProofFailure())
				s.writeProofError(ctx)
				return
			}
		}
	}
	state.MarkResponseReady()
	s.writeResponse(ctx, statusCode, "application/json", data)
}

// nodeID names this gateway in request records: the attested node whose key
// signs their receipts and log batches, so a record and its receipt name the
// same node. A gateway without a proof service has none.
func (s *Server) nodeID() string {
	if s.proofs == nil {
		return ""
	}
	return s.proofs.NodeID()
}

func (s *Server) newStreamProof(requestCtx *requestContext, ctx *schemas.BifrostContext, state *stogas.State) (*proofhttp.Stream, error) {
	if !wantsCommitments(ctx) {
		return nil, nil
	}
	if s.proofs == nil {
		return nil, errors.New("confidential response proof is unavailable")
	}
	input, err := s.proofInput(requestCtx, ctx, state, nil)
	if err != nil {
		return nil, err
	}
	return s.proofs.NewStream(ctx, input)
}

func (s *Server) proofInput(ctx *requestContext, bifrostCtx *schemas.BifrostContext, state *stogas.State, responseJSON []byte) (proofhttp.Input, error) {
	if state == nil || state.Resolution == nil {
		return proofhttp.Input{}, catalog.ErrUnsupportedRequest
	}
	digest, err := ctx.receiptRequestDigest()
	if err != nil {
		return proofhttp.Input{}, err
	}
	return proofhttp.Input{
		RequestDigest: digest,
		ResponseBody:  responseJSON,
		Metadata:      stogas.FinalMetadata(state),
		Receipt:       wantsMetadata(bifrostCtx),
		Salts:         proofSalts(bifrostCtx),
	}, nil
}

func appendStogasReceipt(responseJSON, receiptJSON []byte) ([]byte, error) {
	if len(responseJSON) < 2 || responseJSON[0] != '{' || responseJSON[len(responseJSON)-1] != '}' ||
		!json.Valid(responseJSON) || len(receiptJSON) == 0 || len(receiptJSON) > proof.MaxObjectBytes || !json.Valid(receiptJSON) {
		return nil, errors.New("response proof JSON is invalid")
	}
	separator := []byte(`,"stogas":`)
	if bytes.Equal(responseJSON, []byte("{}")) {
		separator = []byte(`"stogas":`)
	}
	result := make([]byte, 0, len(responseJSON)+len(separator)+len(receiptJSON))
	result = append(result, responseJSON[:len(responseJSON)-1]...)
	result = append(result, separator...)
	result = append(result, receiptJSON...)
	return append(result, '}'), nil
}

func (s *Server) writeProofError(ctx *requestContext) {
	s.writeBifrostError(ctx, responseProofFailure())
}

// receiptContentError explains why a request that asks for commitments to its
// content cannot have them. The gateway admits every other request that they can
// hold. Headers names the headers that asked for them.
func receiptContentError(err error, headers string) (catalog.APIError, bool) {
	refusal := catalog.APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: catalog.ErrorTypeInvalidRequest}
	switch {
	case errors.Is(err, verifier.ErrInexactInteger):
		refusal.Message = "Your request has an integer beyond -9007199254740991 to 9007199254740991, which its commitment cannot hold exactly. Send it as a string, or send the request without " + headers + "."
	case errors.Is(err, verifier.ErrReceiptContent):
		refusal.Message = "Your request has a number beyond -1.7976931348623157e308 to 1.7976931348623157e308, which its commitment cannot hold. Send it as a string, or send the request without " + headers + "."
	default:
		return catalog.APIError{}, false
	}
	return refusal, true
}

// commitmentHeaders names the headers that asked for the request's commitments.
func commitmentHeaders(ctx *schemas.BifrostContext) string {
	switch {
	case wantsMetadata(ctx) && proofSalts(ctx) != nil:
		return stogasHeaderMetadata + " and " + stogasHeaderProofKey
	case proofSalts(ctx) != nil:
		return stogasHeaderProofKey
	default:
		return stogasHeaderMetadata
	}
}

// receiptRequestDigest commits to the received request once, as RFC 8785 JSON without
// its encryption keys. Keeping the digest lets the handler discard its input body before
// waiting on the provider.
func (ctx *requestContext) receiptRequestDigest() (*[64]byte, error) {
	if ctx.requestDigest == nil {
		if len(ctx.body) == 0 {
			return nil, errors.New("receipt request content is empty")
		}
		digest, err := verifier.RequestDigest(ctx.body)
		if err != nil {
			return nil, err
		}
		ctx.requestDigest = (*[64]byte)(&digest)
	}
	return ctx.requestDigest, nil
}
