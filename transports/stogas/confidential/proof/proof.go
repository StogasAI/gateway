package proof

import (
	"encoding/json"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"strings"
	"time"
)

// MaxObjectBytes bounds the response's `stogas` object. The caller's part of the largest request
// record fits it with its receipt and salts, so no response fails for its metadata's size.
const MaxObjectBytes = 96 * 1024
const createdAtLayout = "2006-01-02T15:04:05.000Z"

type Meter = billing.EventMeter

// Metadata is the part of the request record that the caller of the request may read, under the
// record's own names and with its values: Select takes it from the finished record and from
// nothing else. The record's other fields name the organization's keys, members, policies,
// credentials and plugins, repeat what the caller sent, or are settled only after the response.
// PolicyVersionsSHA512 stands for the record's policy_versions, which the caller may not read, and
// UnknownFields is the one of its request_settings that tells the caller something new.
type Metadata struct {
	RequestID            string               `json:"request_id"`
	CreatedAt            string               `json:"created_at"`
	Transport            string               `json:"transport"`
	KeyExchange          string               `json:"key_exchange"`
	CatalogVersion       *uint64              `json:"catalog_version"`
	PolicyVersionsSHA512 string               `json:"policy_versions_sha512,omitempty"`
	UnknownFields        []string             `json:"unknown_fields,omitempty"`
	ProviderAttempts     []ProviderAttempt    `json:"provider_attempts"`
	Performance          Performance          `json:"performance"`
	Usage                billing.RequestUsage `json:"usage"`
	GatewayVersion       string               `json:"gateway_version"`
}

// ProviderAttempt is the record's provider attempt without the credential that made the call and
// the facts of that credential's account. The call's data handling stays: it states where the
// caller's content went.
type ProviderAttempt struct {
	CatalogChainHash         billing.NullableString `json:"catalog_chain_hash"`
	ResolvedCatalogChainHash billing.NullableString `json:"resolved_catalog_chain_hash"`
	Provider                 billing.NullableString `json:"provider"`
	Deployment               billing.NullableString `json:"deployment"`
	Status                   string                 `json:"status"`
	StatusCode               *int                   `json:"status_code"`
	ErrorCode                billing.NullableString `json:"error_code"`
	StartMS                  uint32                 `json:"start_ms"`
	LatencyMS                uint32                 `json:"latency_ms"`
	OutputObserved           bool                   `json:"output_observed"`
	ProviderRequestID        billing.NullableString `json:"provider_request_id"`
	ProviderResponseID       billing.NullableString `json:"provider_response_id"`
	ProviderModel            billing.NullableString `json:"provider_model"`
	ProviderLocation         billing.NullableString `json:"provider_location"`
	ProviderMismatch         []string               `json:"provider_mismatch"`
	ProviderAttestation      map[string]string      `json:"provider_attestation"`
	FinishReason             billing.NullableString `json:"finish_reason"`
	DroppedSettings          []string               `json:"dropped_settings"`
	DroppedHistory           []string               `json:"dropped_history"`
	DataHandling             json.RawMessage        `json:"data_handling"`
}

// Performance holds the record's times without its tool calls, which the response itself shows.
type Performance struct {
	TotalMS         uint32  `json:"total_ms"`
	GatewayUS       uint32  `json:"gateway_us"`
	RateLimitWaitMS uint32  `json:"rate_limit_wait_ms"`
	TTFCMS          *uint32 `json:"ttfc_ms"`
	TTFTMS          *uint32 `json:"ttft_ms"`
	TTFATMS         *uint32 `json:"ttfat_ms"`
}

// Select takes the caller's part of a finished request record.
func Select(event *billing.RequestEvent) Metadata {
	metadata := Metadata{
		RequestID: event.RequestID, CreatedAt: event.CreatedAt, Transport: event.Transport, KeyExchange: event.KeyExchange,
		CatalogVersion: event.CatalogVersion, UnknownFields: event.RequestSettings.UnknownFields,
		ProviderAttempts: make([]ProviderAttempt, len(event.ProviderAttempts)),
		Performance: Performance{
			TotalMS: event.Performance.TotalMS, GatewayUS: event.Performance.GatewayUS, RateLimitWaitMS: event.Performance.RateLimitWaitMS,
			TTFCMS: event.Performance.TTFCMS, TTFTMS: event.Performance.TTFTMS, TTFATMS: event.Performance.TTFATMS,
		},
		Usage: event.Usage, GatewayVersion: event.GatewayVersion,
	}
	if event.PolicyVersions != nil {
		metadata.PolicyVersionsSHA512 = event.PolicyVersions.SHA512()
	}
	for index, attempt := range event.ProviderAttempts {
		metadata.ProviderAttempts[index] = ProviderAttempt{
			CatalogChainHash: attempt.CatalogChainHash, ResolvedCatalogChainHash: attempt.ResolvedCatalogChainHash,
			Provider: attempt.Provider, Deployment: attempt.Deployment, Status: attempt.Status, StatusCode: attempt.StatusCode, ErrorCode: attempt.ErrorCode,
			StartMS: attempt.StartMS, LatencyMS: attempt.LatencyMS, OutputObserved: attempt.OutputObserved,
			ProviderRequestID: attempt.ProviderRequestID, ProviderResponseID: attempt.ProviderResponseID,
			ProviderModel: attempt.ProviderModel, ProviderLocation: attempt.ProviderLocation, ProviderMismatch: attempt.ProviderMismatch,
			ProviderAttestation: attempt.ProviderAttestation, FinishReason: attempt.FinishReason,
			DroppedSettings: attempt.DroppedSettings, DroppedHistory: attempt.DroppedHistory, DataHandling: attempt.DataHandling,
		}
	}
	return metadata
}

type Input struct {
	// RequestDigest is the SHA-512 of the request body's RFC 8785 form.
	RequestDigest *[64]byte
	ResponseBody  []byte
	Metadata      Metadata
	// Receipt asks for a signed receipt. Without it the content is only committed, for the
	// request's record.
	Receipt bool
	// Salts are the salts that the client's proof key gives the request, or nil for fresh ones.
	Salts *[2][32]byte
}

// Receipt holds the gateway's signatures over salted commitments to the request and the
// response, and over the canonical metadata bag. BootSHA512 resolves the hardware-bound
// signer.
type Receipt struct {
	Schema             string `json:"schema"`
	BootSHA512         string `json:"boot_sha512"`
	RequestCommitment  string `json:"request_commitment"`
	ResponseCommitment string `json:"response_commitment"`
	// Signature holds one signature by each of the boot's fast algorithms.
	Signature json.RawMessage `json:"signature"`
}

// Salts are what each commitment hides its content under. Only the caller receives them:
// with them, a commitment proves its content; without them, it reveals nothing about it.
// Logs and exports never hold them.
type Salts struct {
	Request  string `json:"request"`
	Response string `json:"response"`
}

// Object is the opt-in metadata covered by the receipt, excluding Receipt and Salts.
type Object struct {
	Metadata
	NodeID  string  `json:"node_id"`
	Receipt Receipt `json:"receipt"`
	Salts   *Salts  `json:"salts,omitempty"`
}

// validPerformance reports whether each time on the request clock falls within the request.
func validPerformance(performance Performance) bool {
	for _, at := range []*uint32{performance.TTFCMS, performance.TTFTMS, performance.TTFATMS} {
		if at != nil && *at > performance.TotalMS {
			return false
		}
	}
	return true
}

// ValidMetadata reports whether the metadata is that of a request that a provider served, which
// is the only request that gets a receipt.
func ValidMetadata(metadata Metadata) bool {
	if metadata.RequestID == "" || len(metadata.RequestID) > 128 ||
		!validCreatedAt(metadata.CreatedAt) ||
		metadata.CatalogVersion == nil || *metadata.CatalogVersion == 0 || *metadata.CatalogVersion > 9007199254740991 ||
		len(metadata.ProviderAttempts) == 0 ||
		(metadata.PolicyVersionsSHA512 != "" && !isLowerHex(metadata.PolicyVersionsSHA512, 64)) ||
		!validUsage(metadata.Usage) || !validPerformance(metadata.Performance) {
		return false
	}
	for _, attempt := range metadata.ProviderAttempts {
		digest, ok := strings.CutPrefix(string(attempt.CatalogChainHash), "sha512:")
		if !ok || !isLowerHex(digest, 64) {
			return false
		}
	}
	return true
}

func validUsage(usage billing.RequestUsage) bool {
	if !isUSD(usage.UpstreamCostUSD) || !isUSD(usage.BilledCostUSD) ||
		usage.CacheReadSavingsUSD != nil && !isUSD(*usage.CacheReadSavingsUSD) ||
		usage.CacheWriteOverheadUSD != nil && !isUSD(*usage.CacheWriteOverheadUSD) {
		return false
	}
	_, err := billing.ValidateMeters(usage.Meters)
	return err == nil
}

func validCreatedAt(value string) bool {
	parsed, err := time.Parse(createdAtLayout, value)
	return err == nil && parsed.Format(createdAtLayout) == value
}

func isLowerHex(value string, bytes int) bool {
	if len(value) != bytes*2 {
		return false
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func isUSD(value string) bool {
	amount, err := money.Parse(value)
	return err == nil && amount.Sign() >= 0 && amount.String() == value
}
