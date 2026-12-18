package chutese2ee

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEvidenceKeyPossessionVerification(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{PublicKey: &privateKey.PublicKey}
	quote := base64.StdEncoding.EncodeToString([]byte("bound quote"))
	gpuEvidence := []map[string]any{{"arch": "BLACKWELL", "evidence": "bound GPU evidence"}}
	encodedGPU, err := json.Marshal(gpuEvidence)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(quoteField string, fields ...any) instanceEvidence {
		evidence := map[string]any{quoteField: quote, "nvtrust_evidence": string(encodedGPU)}
		// Each pair sets a field, and nil removes it.
		for index := 0; index+1 < len(fields); index += 2 {
			if fields[index+1] == nil {
				delete(evidence, fields[index].(string))
				continue
			}
			evidence[fields[index].(string)] = fields[index+1]
		}
		body, err := json.Marshal(map[string]any{"evidence": evidence})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return instanceEvidence{
			Signature:    base64.StdEncoding.EncodeToString(signature),
			AttestedBody: base64.StdEncoding.EncodeToString(body),
			Quote:        quote,
			GPUEvidence:  gpuEvidence,
		}
	}
	// Chutes guests sign the quote as quote, and older ones as tdx_quote.
	for _, quoteField := range []string{"quote", "tdx_quote"} {
		if signedBody, err := verifyEvidenceKeyPossession(signed(quoteField), certificate); err != nil ||
			signedBody.gpu != string(encodedGPU) || signedBody.workload != nil || signedBody.nvswitch != nil {
			t.Fatalf("valid %s proof: %#v, %v", quoteField, signedBody, err)
		}
	}
	// Guests from release 1.6.0 sign the GPU evidence as gpu_evidence, with NVSwitch evidence and
	// the workload.
	workload := map[string]any{"image_digest": "sha256:" + strings.Repeat("ab", 32), "chute_id": "chute", "config_id": "config"}
	bound := signed("quote", "nvtrust_evidence", nil, "gpu_evidence", string(encodedGPU), "nvswitch_evidence", "[]", "workload", workload)
	if signedBody, err := verifyEvidenceKeyPossession(bound, certificate); err != nil || signedBody.gpu != string(encodedGPU) ||
		signedBody.nvswitch == nil || *signedBody.nvswitch != "[]" || signedBody.workload == nil || signedBody.workload.ConfigID != "config" {
		t.Fatalf("valid workload proof: %#v, %v", signedBody, err)
	}
	valid := signed("quote")

	tests := map[string]instanceEvidence{
		"absent":              {},
		"signature only":      {Signature: valid.Signature, Quote: quote, GPUEvidence: gpuEvidence},
		"body only":           {AttestedBody: valid.AttestedBody, Quote: quote, GPUEvidence: gpuEvidence},
		"malformed signature": {Signature: "%%%", AttestedBody: valid.AttestedBody, Quote: quote, GPUEvidence: gpuEvidence},
		"malformed body":      {Signature: valid.Signature, AttestedBody: "%%%", Quote: quote, GPUEvidence: gpuEvidence},
		"wrong body": {
			Signature:    valid.Signature,
			AttestedBody: base64.StdEncoding.EncodeToString([]byte("different")),
			Quote:        quote,
			GPUEvidence:  gpuEvidence,
		},
		"oversized body": {
			Signature:    valid.Signature,
			AttestedBody: strings.Repeat("A", base64.StdEncoding.EncodedLen(maxAttestedBodySize+1)),
			Quote:        quote,
			GPUEvidence:  gpuEvidence,
		},
		"outer quote mismatch": {
			Signature:    valid.Signature,
			AttestedBody: valid.AttestedBody,
			Quote:        base64.StdEncoding.EncodeToString([]byte("different quote")),
			GPUEvidence:  gpuEvidence,
		},
		"outer GPU evidence mismatch": {
			Signature:    valid.Signature,
			AttestedBody: valid.AttestedBody,
			Quote:        quote,
			GPUEvidence:  []map[string]any{{"arch": "HOPPER"}},
		},
		"both quote fields":     signed("quote", "tdx_quote", quote),
		"both GPU fields":       signed("quote", "gpu_evidence", string(encodedGPU)),
		"GPU evidence as array": signed("quote", "nvtrust_evidence", gpuEvidence),
		"workload without a SHA-256 digest": signed("quote", "nvswitch_evidence", "[]",
			"workload", map[string]any{"image_digest": "sha256:abc", "chute_id": "chute", "config_id": "config"}),
		"workload without a launch config": signed("quote", "nvswitch_evidence", "[]",
			"workload", map[string]any{"image_digest": workload["image_digest"], "chute_id": "chute"}),
	}
	for name, evidence := range tests {
		t.Run(name, func(t *testing.T) {
			if _, verifyErr := verifyEvidenceKeyPossession(evidence, certificate); !errors.Is(verifyErr, ErrAttestationFailed) {
				t.Fatalf("unsafe proof accepted: %v", verifyErr)
			}
		})
	}
}
