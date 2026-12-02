package chutese2ee

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/tee"
)

const (
	maxEvidenceCertSize      = 128 << 10
	maxEvidenceSignatureSize = 16 << 10
	maxAttestedBodySize      = 16 << 20
)

// verifyTDXEvidence checks what Chutes adds to a quote: the certificate whose
// key signed the evidence, the report data that binds the quote to the
// requested nonce and key and to that certificate, and a published
// measurement. Intel's part is the tee package's.
func verifyTDXEvidence(
	ctx context.Context,
	evidence instanceEvidence,
	nonce string,
	publicKey string,
	policy *policySnapshot,
	verifier *tee.TDX,
	now time.Time,
) (*measurementPolicy, bool, error) {
	quoteBytes, err := base64.StdEncoding.Strict().DecodeString(evidence.Quote)
	if err != nil {
		return nil, false, fmt.Errorf("%w: malformed TDX quote", ErrAttestationFailed)
	}
	quote, err := tee.ParseQuote(quoteBytes)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrAttestationFailed, err)
	}

	certificateDER, err := base64.StdEncoding.Strict().DecodeString(evidence.Certificate)
	if err != nil || len(certificateDER) == 0 || len(certificateDER) > maxEvidenceCertSize {
		return nil, false, fmt.Errorf("%w: malformed evidence certificate", ErrAttestationFailed)
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, false, fmt.Errorf("%w: parse evidence certificate", ErrAttestationFailed)
	}
	keyPossessionVerified, err := verifyEvidenceKeyPossession(evidence, certificate)
	if err != nil {
		return nil, false, err
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, false, fmt.Errorf("%w: encode evidence certificate key", ErrAttestationFailed)
	}
	bindingHash := sha256.Sum256([]byte(nonce + publicKey))
	certificateHash := sha256.Sum256(publicKeyDER)
	expectedReportData := make([]byte, 0, sha256.Size*2)
	expectedReportData = append(expectedReportData, bindingHash[:]...)
	expectedReportData = append(expectedReportData, certificateHash[:]...)
	if subtle.ConstantTimeCompare(quote.ReportData(), expectedReportData) != 1 {
		return nil, false, fmt.Errorf("%w: TDX report data is not bound to the requested key", ErrAttestationFailed)
	}

	measurement, err := matchMeasurement(quote.Registers(), policy)
	if err != nil {
		return nil, false, err
	}
	if err := verifier.Verify(ctx, quote, now); err != nil {
		if errors.Is(err, tee.ErrCollateral) {
			return nil, false, fmt.Errorf("%w: %w", ErrVerifierUnavailable, err)
		}
		return nil, false, fmt.Errorf("%w: %w", ErrAttestationFailed, err)
	}
	return measurement, keyPossessionVerified, nil
}

func verifyEvidenceKeyPossession(evidence instanceEvidence, certificate *x509.Certificate) (bool, error) {
	if evidence.Signature == "" && evidence.AttestedBody == "" {
		return false, fmt.Errorf("%w: evidence key-possession proof is missing", ErrAttestationFailed)
	}
	if evidence.Signature == "" || evidence.AttestedBody == "" || certificate == nil {
		return false, fmt.Errorf("%w: incomplete evidence key-possession proof", ErrAttestationFailed)
	}
	if base64.StdEncoding.DecodedLen(len(evidence.Signature)) > maxEvidenceSignatureSize ||
		base64.StdEncoding.DecodedLen(len(evidence.AttestedBody)) > maxAttestedBodySize {
		return false, fmt.Errorf("%w: evidence key-possession proof is too large", ErrAttestationFailed)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(evidence.Signature)
	if err != nil || len(signature) == 0 || len(signature) > maxEvidenceSignatureSize {
		return false, fmt.Errorf("%w: malformed evidence key-possession signature", ErrAttestationFailed)
	}
	body, err := base64.StdEncoding.Strict().DecodeString(evidence.AttestedBody)
	if err != nil || len(body) == 0 || len(body) > maxAttestedBodySize {
		return false, fmt.Errorf("%w: malformed attested evidence body", ErrAttestationFailed)
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N == nil || publicKey.Size() < 256 {
		return false, fmt.Errorf("%w: unsupported evidence certificate key", ErrAttestationFailed)
	}
	digest := sha256.Sum256(body)
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
		return false, fmt.Errorf("%w: evidence key-possession signature validation", ErrAttestationFailed)
	}
	if err := verifyAttestedEvidenceBody(body, evidence); err != nil {
		return false, err
	}
	return true, nil
}

func verifyAttestedEvidenceBody(body []byte, evidence instanceEvidence) error {
	var attested struct {
		Evidence struct {
			// Guests on sek8s releases before October 2026 sign the quote as tdx_quote.
			Quote           string          `json:"quote"`
			TDXQuote        string          `json:"tdx_quote"`
			NVTrustEvidence json.RawMessage `json:"nvtrust_evidence"`
		} `json:"evidence"`
	}
	err := json.Unmarshal(body, &attested)
	signedQuote := cmp.Or(attested.Evidence.Quote, attested.Evidence.TDXQuote)
	if err != nil || signedQuote == "" || len(attested.Evidence.NVTrustEvidence) == 0 ||
		(attested.Evidence.Quote != "" && attested.Evidence.TDXQuote != "") {
		return fmt.Errorf("%w: malformed signed evidence body", ErrAttestationFailed)
	}
	outerQuote, outerErr := base64.StdEncoding.Strict().DecodeString(evidence.Quote)
	attestedQuote, attestedErr := base64.StdEncoding.Strict().DecodeString(signedQuote)
	if outerErr != nil || attestedErr != nil || len(outerQuote) == 0 ||
		subtle.ConstantTimeCompare(outerQuote, attestedQuote) != 1 {
		return fmt.Errorf("%w: signed TDX quote does not match evidence", ErrAttestationFailed)
	}
	var encodedGPUEvidence string
	if err := json.Unmarshal(attested.Evidence.NVTrustEvidence, &encodedGPUEvidence); err != nil || encodedGPUEvidence == "" {
		return fmt.Errorf("%w: malformed signed GPU evidence", ErrAttestationFailed)
	}
	var attestedGPUEvidence []map[string]any
	if err := json.Unmarshal([]byte(encodedGPUEvidence), &attestedGPUEvidence); err != nil {
		return fmt.Errorf("%w: malformed signed GPU evidence", ErrAttestationFailed)
	}
	attestedGPUJSON, attestedErr := json.Marshal(attestedGPUEvidence)
	outerGPUJSON, outerErr := json.Marshal(evidence.GPUEvidence)
	if attestedErr != nil || outerErr != nil || !bytes.Equal(attestedGPUJSON, outerGPUJSON) {
		return fmt.Errorf("%w: signed GPU evidence does not match evidence", ErrAttestationFailed)
	}
	return nil
}
