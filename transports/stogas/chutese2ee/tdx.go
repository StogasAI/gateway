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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/tee"
)

const (
	maxEvidenceCertSize      = 128 << 10
	maxEvidenceSignatureSize = 16 << 10
	maxAttestedBodySize      = 16 << 20
	maxWorkloadIDLength      = 128
)

var imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// instanceWorkload is what a guest from release 1.6.0 binds into its quote about the pod that
// asked for it: the registry digest of the pod's container image, its chute and the launch config
// that it started with.
type instanceWorkload struct {
	ImageDigest string `json:"image_digest"`
	ChuteID     string `json:"chute_id"`
	ConfigID    string `json:"config_id"`
}

// signedEvidence is what the instance signed with its certificate's key: the quote, the GPU
// evidence and, from guest release 1.6.0, the NVSwitch evidence exactly as the guest returned
// them, which its quote binds by their hashes, and the workload.
type signedEvidence struct {
	gpu      string
	nvswitch *string
	workload *instanceWorkload
}

// checkedEvidence is what an instance's evidence proves once Intel's signature over its quote
// holds: the measurement that the quote matched, the NVSwitch evidence for NVIDIA to check, and
// the workload that the quote binds, which guests before release 1.6.0 leave out.
type checkedEvidence struct {
	quote                 *tee.Quote
	measurement           *measurementPolicy
	switches              []map[string]any
	workload              *instanceWorkload
	keyPossessionVerified bool
}

// verifyTDXEvidence checks an instance's evidence: what Chutes adds to the quote, then Intel's
// signature over the quote, which is the tee package's.
func verifyTDXEvidence(
	ctx context.Context,
	evidence instanceEvidence,
	chuteID string,
	instance discoveredInstance,
	nonce string,
	policy *policySnapshot,
	verifier *tee.TDX,
	now time.Time,
) (checkedEvidence, error) {
	checked, err := checkEvidence(evidence, chuteID, instance, nonce, policy)
	if err != nil {
		return checkedEvidence{}, err
	}
	if err := verifier.Verify(ctx, checked.quote, now); err != nil {
		if errors.Is(err, tee.ErrCollateral) {
			return checkedEvidence{}, fmt.Errorf("%w: %w", ErrVerifierUnavailable, err)
		}
		return checkedEvidence{}, fmt.Errorf("%w: %w", ErrAttestationFailed, err)
	}
	return checked, nil
}

// checkEvidence checks what Chutes adds to a quote: the certificate whose key signed the
// evidence, a published measurement, and the report data that binds the quote to the requested
// nonce and the instance's key, to that certificate and, from guest release 1.6.0, to the pod's
// workload and the exact GPU and NVSwitch evidence. A quote that binds a workload must name the
// chute that was asked for and the launch config that discovery lists for the instance. The
// measurement decides whether the quote binds a workload, because the hardware signs the
// measurement and the evidence alone could leave the workload out.
func checkEvidence(
	evidence instanceEvidence,
	chuteID string,
	instance discoveredInstance,
	nonce string,
	policy *policySnapshot,
) (checkedEvidence, error) {
	if evidence.TEEType != "" && evidence.TEEType != "tdx" {
		return checkedEvidence{}, fmt.Errorf("%w: unsupported TEE type %q", ErrAttestationFailed, evidence.TEEType)
	}
	quoteBytes, err := base64.StdEncoding.Strict().DecodeString(evidence.Quote)
	if err != nil {
		return checkedEvidence{}, fmt.Errorf("%w: malformed TDX quote", ErrAttestationFailed)
	}
	quote, err := tee.ParseQuote(quoteBytes)
	if err != nil {
		return checkedEvidence{}, fmt.Errorf("%w: %w", ErrAttestationFailed, err)
	}

	certificateDER, err := base64.StdEncoding.Strict().DecodeString(evidence.Certificate)
	if err != nil || len(certificateDER) == 0 || len(certificateDER) > maxEvidenceCertSize {
		return checkedEvidence{}, fmt.Errorf("%w: malformed evidence certificate", ErrAttestationFailed)
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return checkedEvidence{}, fmt.Errorf("%w: parse evidence certificate", ErrAttestationFailed)
	}
	signed, err := verifyEvidenceKeyPossession(evidence, certificate)
	if err != nil {
		return checkedEvidence{}, err
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return checkedEvidence{}, fmt.Errorf("%w: encode evidence certificate key", ErrAttestationFailed)
	}

	measurement, err := matchMeasurement(quote.Registers(), policy)
	if err != nil {
		return checkedEvidence{}, err
	}
	switch bound := signed.workload != nil || signed.nvswitch != nil; {
	case measurement.BindsWorkload && (signed.workload == nil || signed.nvswitch == nil):
		return checkedEvidence{}, fmt.Errorf("%w: guest release %s binds a workload, which the evidence leaves out", ErrAttestationFailed, measurement.Version)
	case !measurement.BindsWorkload && bound:
		return checkedEvidence{}, fmt.Errorf("%w: guest release %s binds no workload, which the evidence names", ErrAttestationFailed, measurement.Version)
	}

	binding := sha256.Sum256([]byte(nonce + instance.PublicKey))
	if signed.workload != nil {
		// sha256(n || image digest || sha256(chute ID) || sha256(launch config ID) ||
		// sha256(GPU evidence) || sha256(NVSwitch evidence)), with n the hash of the nonce and key.
		digest, _ := hex.DecodeString(signed.workload.ImageDigest[len("sha256:"):])
		chute := sha256.Sum256([]byte(signed.workload.ChuteID))
		config := sha256.Sum256([]byte(signed.workload.ConfigID))
		gpus := sha256.Sum256([]byte(signed.gpu))
		switches := sha256.Sum256([]byte(*signed.nvswitch))
		binding = sha256.Sum256(bytes.Join([][]byte{binding[:], digest, chute[:], config[:], gpus[:], switches[:]}, nil))
	}
	certificateHash := sha256.Sum256(publicKeyDER)
	expectedReportData := make([]byte, 0, sha256.Size*2)
	expectedReportData = append(expectedReportData, binding[:]...)
	expectedReportData = append(expectedReportData, certificateHash[:]...)
	if subtle.ConstantTimeCompare(quote.ReportData(), expectedReportData) != 1 {
		return checkedEvidence{}, fmt.Errorf("%w: TDX report data is not bound to the requested key", ErrAttestationFailed)
	}

	checked := checkedEvidence{quote: quote, measurement: measurement, workload: signed.workload, keyPossessionVerified: true}
	if signed.workload == nil {
		return checked, nil
	}
	if signed.workload.ChuteID != chuteID {
		return checkedEvidence{}, fmt.Errorf("%w: the quote is for another chute", ErrAttestationFailed)
	}
	if instance.ConfigID == "" || signed.workload.ConfigID != instance.ConfigID {
		return checkedEvidence{}, fmt.Errorf("%w: the quote is for another launch config than discovery lists for the instance", ErrAttestationFailed)
	}
	if err := json.Unmarshal([]byte(*signed.nvswitch), &checked.switches); err != nil {
		return checkedEvidence{}, fmt.Errorf("%w: malformed signed NVSwitch evidence", ErrAttestationFailed)
	}
	if len(checked.switches) != *measurement.NVSwitchCount {
		return checkedEvidence{}, fmt.Errorf("%w: %d NVSwitches attested, and the host class passes through %d",
			ErrGPUAttestationFailed, len(checked.switches), *measurement.NVSwitchCount)
	}
	return checked, nil
}

// verifyEvidenceKeyPossession checks that the certificate's key signed the evidence body, which
// proves that the instance that answered holds the key that its quote binds, and returns what the
// instance signed.
func verifyEvidenceKeyPossession(evidence instanceEvidence, certificate *x509.Certificate) (signedEvidence, error) {
	if evidence.Signature == "" && evidence.AttestedBody == "" {
		return signedEvidence{}, fmt.Errorf("%w: evidence key-possession proof is missing", ErrAttestationFailed)
	}
	if evidence.Signature == "" || evidence.AttestedBody == "" || certificate == nil {
		return signedEvidence{}, fmt.Errorf("%w: incomplete evidence key-possession proof", ErrAttestationFailed)
	}
	if base64.StdEncoding.DecodedLen(len(evidence.Signature)) > maxEvidenceSignatureSize ||
		base64.StdEncoding.DecodedLen(len(evidence.AttestedBody)) > maxAttestedBodySize {
		return signedEvidence{}, fmt.Errorf("%w: evidence key-possession proof is too large", ErrAttestationFailed)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(evidence.Signature)
	if err != nil || len(signature) == 0 || len(signature) > maxEvidenceSignatureSize {
		return signedEvidence{}, fmt.Errorf("%w: malformed evidence key-possession signature", ErrAttestationFailed)
	}
	body, err := base64.StdEncoding.Strict().DecodeString(evidence.AttestedBody)
	if err != nil || len(body) == 0 || len(body) > maxAttestedBodySize {
		return signedEvidence{}, fmt.Errorf("%w: malformed attested evidence body", ErrAttestationFailed)
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N == nil || publicKey.Size() < 256 {
		return signedEvidence{}, fmt.Errorf("%w: unsupported evidence certificate key", ErrAttestationFailed)
	}
	digest := sha256.Sum256(body)
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
		return signedEvidence{}, fmt.Errorf("%w: evidence key-possession signature validation", ErrAttestationFailed)
	}
	return parseSignedEvidence(body, evidence)
}

// parseSignedEvidence reads the signed body, whose quote and GPU evidence must be those of the
// outer evidence. Guests before release 1.6.0 sign the GPU evidence as nvtrust_evidence and add
// neither NVSwitch evidence nor a workload, and guests before October 2026 sign the quote as
// tdx_quote.
func parseSignedEvidence(body []byte, evidence instanceEvidence) (signedEvidence, error) {
	var attested struct {
		Evidence struct {
			Quote            string            `json:"quote"`
			TDXQuote         string            `json:"tdx_quote"`
			GPUEvidence      *string           `json:"gpu_evidence"`
			NVTrustEvidence  *string           `json:"nvtrust_evidence"`
			NVSwitchEvidence *string           `json:"nvswitch_evidence"`
			Workload         *instanceWorkload `json:"workload"`
		} `json:"evidence"`
	}
	err := json.Unmarshal(body, &attested)
	signed := attested.Evidence
	signedQuote := cmp.Or(signed.Quote, signed.TDXQuote)
	gpu := signed.GPUEvidence
	if gpu == nil {
		gpu = signed.NVTrustEvidence
	}
	if err != nil || signedQuote == "" || (signed.Quote != "" && signed.TDXQuote != "") ||
		gpu == nil || *gpu == "" || (signed.GPUEvidence != nil && signed.NVTrustEvidence != nil) {
		return signedEvidence{}, fmt.Errorf("%w: malformed signed evidence body", ErrAttestationFailed)
	}
	if workload := signed.Workload; workload != nil && (!imageDigestPattern.MatchString(workload.ImageDigest) ||
		workload.ChuteID == "" || len(workload.ChuteID) > maxWorkloadIDLength ||
		workload.ConfigID == "" || len(workload.ConfigID) > maxWorkloadIDLength) {
		return signedEvidence{}, fmt.Errorf("%w: malformed signed workload", ErrAttestationFailed)
	}
	outerQuote, outerErr := base64.StdEncoding.Strict().DecodeString(evidence.Quote)
	attestedQuote, attestedErr := base64.StdEncoding.Strict().DecodeString(signedQuote)
	if outerErr != nil || attestedErr != nil || len(outerQuote) == 0 ||
		subtle.ConstantTimeCompare(outerQuote, attestedQuote) != 1 {
		return signedEvidence{}, fmt.Errorf("%w: signed TDX quote does not match evidence", ErrAttestationFailed)
	}
	var attestedGPUEvidence []map[string]any
	if err := json.Unmarshal([]byte(*gpu), &attestedGPUEvidence); err != nil {
		return signedEvidence{}, fmt.Errorf("%w: malformed signed GPU evidence", ErrAttestationFailed)
	}
	attestedGPUJSON, attestedErr := json.Marshal(attestedGPUEvidence)
	outerGPUJSON, outerErr := json.Marshal(evidence.GPUEvidence)
	if attestedErr != nil || outerErr != nil || !bytes.Equal(attestedGPUJSON, outerGPUJSON) {
		return signedEvidence{}, fmt.Errorf("%w: signed GPU evidence does not match evidence", ErrAttestationFailed)
	}
	return signedEvidence{gpu: *gpu, nvswitch: signed.NVSwitchEvidence, workload: signed.Workload}, nil
}
