package billing

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"io"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/sync/singleflight"
)

const (
	authorizeTimeout = 1500 * time.Millisecond
	// Waiting in the organization's queue and for a connection ends this long
	// before the authorization deadline, so a statement that starts can finish.
	// One cut off loses its connection and needs a close, which under overload
	// costs the pool more than the requests it fails.
	authorizeStatementReserve  = 250 * time.Millisecond
	holdSettlementExpiryBuffer = 20 * time.Minute

	// GatewayRequestLifetime bounds direct inference, so a hold that outlives it
	// by holdSettlementExpiryBuffer failed to settle and raises an alert.
	GatewayRequestLifetime = time.Hour
	ManagedUpstreamByok    = "stogas"
)

const authorizeHoldArguments = `
  $1::text,
  $2::text,
  $3::text,
  $4::text,
  $5::uuid,
  $6::uuid,
  $7::text,
  $8::text,
  $9::numeric,
  $10::numeric,
  $11::timestamptz,
  $12::text,
  $13::jsonb,
  $14::text,
  $15::timestamptz,
  $16::numeric,
  $17::numeric,
  $18::numeric,
  $19::timestamptz,
  $20::bigint,
  $21::jsonb,
  $22::jsonb,
  $23::jsonb,
  $24::numeric,
  $25::text,
  $26::uuid,
  $27::uuid[],
  $28::uuid
`

const authorizeHoldColumns = "result, hold_id, user_id, key_id, member_folder_id, organization_id, authorized_billed_cost_usd, created_at, expires_at, upstream_byok, upstream_byok_binding, config_current, wait_ms, requests_per_second, limit_name, limit_each, limit_used, limit_maximum, refusing_id, byok_fee_bps"

const closeRequestArguments = `
  $1::uuid,
  $2::text,
  $3::timestamptz
`

type authorizeRow struct {
	Result                  string
	HoldID                  *string
	UserID                  *string
	KeyID                   *string
	MemberFolderID          *string
	OrganizationID          *string
	AuthorizedBilledCostUSD *string
	CreatedAt               *time.Time
	ExpiresAt               *time.Time
	UpstreamByok            *string
	UpstreamByokBinding     *string
	ConfigCurrent           bool
	// WaitMS is how long an admitted request waits to start, or how long a
	// refusal lasts: nil when it never ends, and neverFits.
	WaitMS *int64
	// RequestsPerSecond is the organization's platform rate, which results that
	// checked it report.
	RequestsPerSecond *int32
	// LimitName and LimitEach name the policy limit that refused the request, and what it counts on
	// its own.
	LimitName, LimitEach *string
	// LimitUsed and LimitMaximum are that limit's use and its maximum, in decimals.
	LimitUsed, LimitMaximum *string
	// RefusingID is the resource whose limit, state or expiry refused the request.
	RefusingID *string
	// ByokFeeBPS is the organization's BYOK fee in basis points, with an authorized request.
	ByokFeeBPS *int32
}

func (r *authorizeRow) fields() []any {
	return []any{
		&r.Result, &r.HoldID, &r.UserID, &r.KeyID, &r.MemberFolderID, &r.OrganizationID, &r.AuthorizedBilledCostUSD,
		&r.CreatedAt, &r.ExpiresAt, &r.UpstreamByok, &r.UpstreamByokBinding, &r.ConfigCurrent, &r.WaitMS,
		&r.RequestsPerSecond, &r.LimitName, &r.LimitEach, &r.LimitUsed, &r.LimitMaximum, &r.RefusingID, &r.ByokFeeBPS,
	}
}

type Authorization struct {
	releaseFinalization     func()
	holdID                  string
	AuthorizedBilledCostUSD *money.USD
	// Unmeasured is that of the hold's request.
	Unmeasured bool
	// ByokFeeBPS is the organization's BYOK fee in basis points as the hold keeps it: a request
	// on a customer credential bills this share of its provider cost, which the settlement checks.
	ByokFeeBPS         int64
	CreatedAt          time.Time
	MemberFolderID     *string
	KeyID              string
	OrganizationID     string
	ProductKey         string
	ProviderKey        string
	RequestID          string
	UserID             string
	UpstreamByok       string
	UpstreamByokSecret string
	// UpstreamByokTarget is the public target of an AWS, Azure or Google Cloud credential.
	UpstreamByokTarget *CloudTarget
	AzureBinding       *AzureBinding
	UpstreamTargetJSON string
	// PostgreSQL spreads an organization's requests over time at its platform
	// request rate: a request admitted beyond it calls no provider before
	// StartAt. A move keeps it.
	StartAt time.Time
}

// UpstreamTarget is the provider target that a hold binds. ProcessingLocations and
// StorageLocations list the places that a binding's locations can be, or are nil when any place
// will do.
type UpstreamTarget struct {
	DeploymentType      string   `json:"deploymentType"`
	Hosting             string   `json:"hosting"`
	Model               string   `json:"model"`
	ModelFormat         string   `json:"modelFormat"`
	ModelVersion        string   `json:"modelVersion"`
	ProcessingLocations []string `json:"processingLocations"`
	StorageLocations    []string `json:"storageLocations"`
}

type AzureBinding struct {
	// ID names the target in a hold; cached configuration leaves it empty.
	ID                 string `json:"id,omitempty"`
	DeploymentName     string `json:"deploymentName"`
	DeploymentType     string `json:"deploymentType"`
	Endpoint           string `json:"endpoint"`
	Hosting            string `json:"hosting"`
	ModelFormat        string `json:"modelFormat"`
	ModelName          string `json:"modelName"`
	ModelVersion       string `json:"modelVersion"`
	ProcessingLocation string `json:"processingLocation"`
	StorageLocation    string `json:"storageLocation"`
}

type azureBoundBinding struct {
	Binding AzureBinding `json:"binding"`
	Schema  string       `json:"schema"`
}

// takeBinding takes the Azure target that a hold bound to a credential of the mode and provider,
// and reports whether the hold returned what such a credential needs: a valid binding for a
// customer's Azure credential, and no binding otherwise.
func (a *Authorization) takeBinding(mode, provider string, raw *string) bool {
	if mode == "managed" || provider != "azure" {
		return raw == nil
	}
	return a.bindAzure(raw)
}

// bindAzure takes the Azure target that the hold bound, and reports whether there was a valid one.
func (a *Authorization) bindAzure(raw *string) bool {
	bound, err := parseAzureBoundBinding(derefString(raw))
	if err != nil {
		return false
	}
	a.AzureBinding = &bound.Binding
	return true
}

// held takes the customer credential that the hold bound, with the secret that the request opened.
func (a *Authorization) held(credential *CachedCredential, secret string) {
	a.UpstreamByokSecret = secret
	a.UpstreamByokTarget = credential.Target
}

// parseAzureBoundBinding reads the binding that the hold function wrote. It accepts keys that it
// does not know, because the database's functions add keys before every gateway release reads
// them, and a release that refused them would refuse every Azure hold until it was replaced. A
// key that limits how a target may be used needs a new schema literal instead.
func parseAzureBoundBinding(raw string) (azureBoundBinding, error) {
	decoder := json.NewDecoder(bytes.NewReader([]byte(raw)))
	value := azureBoundBinding{}
	if err := decoder.Decode(&value); err != nil {
		return azureBoundBinding{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return azureBoundBinding{}, errors.New("invalid Azure binding: trailing JSON")
	}
	if value.Schema != "stogas.azure-binding.v1" ||
		value.Binding.ID == "" ||
		value.Binding.DeploymentName == "" ||
		value.Binding.DeploymentType == "" ||
		value.Binding.Endpoint == "" ||
		value.Binding.Hosting == "" ||
		value.Binding.ModelFormat == "" ||
		value.Binding.ModelName == "" ||
		value.Binding.ModelVersion == "" ||
		value.Binding.ProcessingLocation == "" ||
		value.Binding.StorageLocation == "" {
		return azureBoundBinding{}, errors.New("invalid Azure binding")
	}
	return value, nil
}

type Service struct {
	db                         *GatewayDB
	authorizeHoldQuery         string
	authorizeHoldsQuery        string
	closeRequestQuery          string
	keyConfigQuery             string
	keyLimitsQuery             string
	toolQueries                chan struct{}
	keyConfigs                 keyConfigCache
	keyConfigFlights           singleflight.Group
	authorizations             authorizationActivity
	organizationQueues         organizationQueues
	credentialRequests         localRequestLimiter
	organizationRequests       localRequestLimiter
	organizationRates          organizationRates
	apiKeys                    verifiedAPIKeyCache
	refusals                   refusalCache
	unknownKeys                refusalCache
	rejectionLogs              rejectionLogBuffer
	finalizations              finalizationState
	logBatches                 logBatchState
	underReservedSettlements   atomic.Uint64
	negativeBalanceSettlements atomic.Uint64
	settleQuery                string
	keepFailedLogQuery         string
	byokCheckTargetQuery       string
	stopAzureTargetQuery       string
	recordByokCheckQuery       string
	peersQuery                 string
	exportFailuresQuery        string
	exportSuccessesQuery       string
	// Each hold records the boot that owns it, so Control can release the
	// holds of a boot that stopped.
	nodeID                  string
	apiKeyPepper            string
	apiKeyPepperFingerprint string
	inferenceTokenKey       *inferenceTokenKey
	byok                    *byokCipher
	cpu                     func(organization string, do func()) error
}

// ShareCPU makes the compilation of an organization's policies take its turn among all work for
// organizations. Call it before serving.
func (s *Service) ShareCPU(run func(organization string, do func()) error) { s.cpu = run }

func (s *Service) shareCPU(organization string, do func()) error {
	if s.cpu == nil {
		do()
		return nil
	}
	return s.cpu(organization, do)
}

type DiagnosticsSnapshot struct {
	KeyConfigCache PolicyCacheDiagnostics    `json:"keyConfigCache"`
	RedactionCache PolicyCacheDiagnostics    `json:"redactionCache"`
	RejectionLogs  RejectionLogDiagnostics   `json:"rejectionLogs"`
	Database       *DatabaseDiagnostics      `json:"database,omitempty"`
	LocalAdmission LocalAdmissionDiagnostics `json:"localAdmission"`
	Settlement     SettlementDiagnostics     `json:"settlement"`
	LogBatches     LogBatchDiagnostics       `json:"logBatches"`
	// APIKeyPepperFingerprint names the pepper that signs and hashes API keys.
	APIKeyPepperFingerprint string `json:"apiKeyPepperFingerprint,omitempty"`
}

func NewService(
	ctx context.Context,
	databaseURL string,
	databaseSchema string,
	apiKeyPepper string,
	byokEncryptionSecret string,
	inferenceTokenKey string,
	nodeID string,
) (*Service, error) {
	tokenKey, err := newInferenceTokenKey(inferenceTokenKey, apiKeyPepper)
	if err != nil {
		return nil, err
	}
	byok, err := newByokCipher(byokEncryptionSecret)
	if err != nil {
		return nil, err
	}
	db, err := NewGatewayDB(ctx, databaseURL, databaseSchema)
	if err != nil {
		return nil, err
	}

	service := &Service{
		db:                      db,
		authorizeHoldQuery:      db.functionQuery("authorize_gateway_hold", authorizeHoldColumns, authorizeHoldArguments),
		authorizeHoldsQuery:     db.functionQuery("authorize_gateway_holds", "ordinal, "+authorizeHoldColumns, "$1::jsonb, $2::uuid[]"),
		closeRequestQuery:       db.functionQuery("close_gateway_request", "*", closeRequestArguments),
		keyConfigQuery:          db.functionQuery("gateway_api_key_config", keyConfigColumns, keyConfigArguments),
		keyLimitsQuery:          db.functionQuery("gateway_api_key_limits", "*", "$1::text, $2::text"),
		toolQueries:             make(chan struct{}, poolConns/3),
		settleQuery:             db.functionQuery("settle_gateway_request_logs", "request_id, result", "$1::json, $2::json, $3::json"),
		keepFailedLogQuery:      db.functionQuery("keep_failed_gateway_request_log", "*", "$1::uuid, $2::json"),
		byokCheckTargetQuery:    db.functionQuery("gateway_byok_check_target", "result, provider, encrypted_secret, encryption_key_id, target, encryption_keys", "$1::text, $2::text, $3::uuid"),
		recordByokCheckQuery:    db.functionQuery("gateway_record_byok_check", "result, checked_at", "$1::text, $2::text, $3::uuid, $4::text, $5::text, $6::boolean"),
		stopAzureTargetQuery:    db.functionQuery("gateway_stop_azure_target", "*", "$1::text, $2::uuid, $3::text"),
		peersQuery:              db.functionQuery("gateway_peers", "node_id, address, tls_spki_sha512", ""),
		inferenceTokenKey:       tokenKey,
		nodeID:                  nodeID,
		apiKeyPepper:            apiKeyPepper,
		apiKeyPepperFingerprint: apiKeyPepperFingerprint(apiKeyPepper),
		byok:                    byok,

		exportFailuresQuery:  db.functionQuery("gateway_record_export_failures", "*", "$1::jsonb"),
		exportSuccessesQuery: db.functionQuery("gateway_record_export_successes", "*", "$1::jsonb"),
	}
	if err := db.checkQueries(
		ctx,
		service.authorizeHoldQuery,
		service.authorizeHoldsQuery,
		service.closeRequestQuery,
		service.keyConfigQuery,
		service.keyLimitsQuery,
		service.settleQuery,
		service.keepFailedLogQuery,
		service.byokCheckTargetQuery,
		service.stopAzureTargetQuery,
		service.recordByokCheckQuery,
		service.peersQuery,
		service.exportFailuresQuery,
		service.exportSuccessesQuery,
	); err != nil {
		db.Close()
		return nil, err
	}
	return service, nil
}

func (s *Service) Close() {
	s.keyConfigs.close()
	s.closeFinalizations()
	if done := s.stopRejectionLogs(); done != nil {
		<-done
	}
	if s.db != nil {
		s.db.Close()
	}
}

func (s *Service) Diagnostics() DiagnosticsSnapshot {
	if s == nil {
		return DiagnosticsSnapshot{}
	}
	return DiagnosticsSnapshot{
		KeyConfigCache: s.keyConfigs.diagnostics(),
		RedactionCache: s.keyConfigs.redactionDiagnostics(),
		RejectionLogs:  s.rejectionLogs.snapshot(),
		Database:       s.db.Diagnostics(),
		LocalAdmission: s.localAdmissionDiagnostics(),
		Settlement:     s.settlementDiagnostics(),
		LogBatches:     s.logBatchDiagnostics(),
		// The monitor compares it with Control's and with its probe key's.
		APIKeyPepperFingerprint: s.apiKeyPepperFingerprint,
	}
}

// parseVerifiedAPIKey returns the claims of a key and its hash.
func (s *Service) parseVerifiedAPIKey(rawAPIKey string) (*APIKeyClaims, string, error) {
	if s == nil || !hasSignedAPIKeyShape(rawAPIKey) {
		return nil, "", errInvalidAPIKeyShape
	}
	apiKeyHash := hashAPIKey(rawAPIKey, s.apiKeyPepper)
	cacheKey := "api:" + apiKeyHash
	if claims, ok := s.apiKeys.get(cacheKey); ok {
		return claims, apiKeyHash, nil
	}
	claims, err := parseSignedAPIKey(rawAPIKey, s.apiKeyPepper)
	if err != nil {
		return nil, "", err
	}
	claims.admissionKey = cacheKey
	s.apiKeys.put(cacheKey, claims)
	return claims, apiKeyHash, nil
}

func (s *Service) ParseAPIKey(rawAPIKey string) (*APIKeyClaims, error) {
	if s == nil {
		return nil, ErrInvalidAPIKey
	}
	claims, _, err := s.parseVerifiedAPIKey(rawAPIKey)
	if err != nil {
		return nil, ErrInvalidAPIKey
	}
	now := time.Now()
	if err := s.refusals.get(callerKey(claims, nil), nil, now); err != nil {
		return claims, err
	}
	if err := s.admitCredential(claims.admissionKey, claims.OrganizationID, now); err != nil {
		return claims, err
	}
	return claims, s.admitOrganization(claims.admissionKey, claims.OrganizationID, now)
}

func (s *Service) ParseTokenCredential(raw string) (*TokenCredential, error) {
	if s == nil {
		return nil, ErrInvalidAPIKey
	}
	credential, err := parseTokenCredential(raw, s.inferenceTokenKey, time.Now())
	if err != nil {
		return nil, err
	}
	caller := callerKey(nil, credential)
	now := time.Now()
	if snapshot, ok := s.keyConfigs.get(caller, now); ok {
		credential.Claims = snapshot.Claims
	}
	if err := s.refusals.get(caller, nil, now); err != nil {
		return credential, err
	}
	organizationID := ""
	if credential.Claims != nil {
		organizationID = credential.Claims.OrganizationID
	}
	return credential, s.admitCredential(tokenAdmissionKey(credential), organizationID, now)
}

// UsageReservation records quantities once before authorization. Text remains
// in exact UTF-8 bytes; standard text tokens divide it by four.
type UsageReservation struct {
	InputTokens  int64
	OutputTokens int64
	// ReasoningTokens is the part of OutputTokens that the request can spend on reasoning.
	ReasoningTokens int64
	InputTextBytes  int64
}

// HoldRequest authorizes one deployment and credential pair. Previous is the
// request's hold when a provider failure moves the request to this pair: one
// statement releases that hold and holds this pair, and a refused move leaves
// the previous hold as it was.
type HoldRequest struct {
	RawAPIKey                string
	Token                    *TokenCredential
	RequestID                string
	ProviderKey              string
	ProductKey               string
	EstimatedUpstreamCostUSD string
	// EstimatedInputCostUSD is the part of the estimate that input tokens cost.
	EstimatedInputCostUSD string
	// Unmeasured says that the estimate took a standard figure for input that the request does not show.
	Unmeasured bool
	Usage      UsageReservation
	Snapshot   *KeyConfigSnapshot
	Prepared   *PreparedCredential
	// ActiveLimits names the limits that count this pair because it matches them.
	ActiveLimits []policy.LimitMatch
	// Uncounted keeps the request out of every limit of requests and of concurrent requests. It is one that the
	// gateway sends by itself for a request that counted.
	Uncounted       bool
	EncryptionKeys  customerkey.Keys
	UpstreamTarget  *UpstreamTarget
	RequestLifetime time.Duration
	Previous        *Authorization
	// KeepMemory keeps the request's memory charge after the request ends,
	// until the returned function runs. A close of a hold that the database
	// may have made without answering keeps it.
	KeepMemory func() (release func())
}

// Authorize places the hold that admits a request to its pair's provider. A
// request whose ctx ends while it waits for its organization's statement
// leaves the queue.
func (s *Service) Authorize(ctx context.Context, request HoldRequest) (*Authorization, error) {
	var claims *APIKeyClaims
	apiKeyHash := ""
	if request.Token == nil {
		var err error
		claims, apiKeyHash, err = s.parseVerifiedAPIKey(request.RawAPIKey)
		if err != nil {
			return nil, ErrInvalidAPIKey
		}
	}
	return s.authorizeResolvedRequest(ctx, apiKeyHash, claims, request)
}

// PairRefused reports a refusal that another deployment and credential pair
// can pass: its credential is unusable, disabled or expired, or its cost,
// tokens or matched limits reach an amount or the balance.
func PairRefused(err error) bool {
	var refusal *RequestError
	if !errors.As(err, &refusal) {
		return false
	}
	switch refusal {
	case ErrInsufficientBalance, ErrBalanceHeld, ErrByok, ErrByokRequired, ErrByokTarget, errByokNotAllowed:
		return true
	}
	// Other policy results are limits, except a disabled or expired scope that
	// every pair shares.
	code := refusal.Code
	return policyResultErrors[code] != nil && (strings.HasPrefix(code, "credential_") ||
		!strings.HasSuffix(code, "_disabled") && !strings.HasSuffix(code, "_expired"))
}

func (s *Service) authorizeResolvedRequest(ctx context.Context, apiKeyHash string, claims *APIKeyClaims, request HoldRequest) (*Authorization, error) {
	snapshot, prepared, token, previous := request.Snapshot, request.Prepared, request.Token, request.Previous
	// A request keeps one settlement place through every pair it moves to.
	var releaseFinalization func()
	if previous == nil {
		var err error
		releaseFinalization, err = s.reserveFinalization()
		if err != nil {
			return nil, err
		}
		defer func() {
			if releaseFinalization != nil {
				releaseFinalization()
			}
		}()
	}
	if snapshot == nil || snapshot.Config == nil || snapshot.Claims == nil || snapshot.CredentialsGeneration < 1 || snapshot.Versions == nil {
		return nil, ErrGatewayUnavailable
	}
	if prepared == nil || prepared.snapshot != snapshot || prepared.provider != request.ProviderKey {
		return nil, ErrByok
	}
	releaseAuthorization := s.authorizations.start()
	defer releaseAuthorization()
	// Times are whole microseconds, as PostgreSQL stores them, so that a
	// batch and a single authorization receive the same values.
	started := time.Now().Truncate(time.Microsecond)
	pending, err := s.pendingAuthorization(apiKeyHash, claims, request, started)
	if err != nil {
		return nil, err
	}
	waitCtx, cancelWait := context.WithDeadline(ctx, pending.waitUntil)
	outcome := s.authorizeInOrder(waitCtx, snapshot.Claims.OrganizationID, pending)
	cancelWait()
	if outcome.err != nil {
		// A statement that never left the gateway cannot have created a hold, so
		// it needs no close. An exhausted pool or an unreachable database then
		// gets no extra calls from the requests it already failed. A move that
		// may have committed leaves either hold for settlement, which accepts
		// the previous pair's log without usage.
		if outcome.sent && !pgconn.SafeToRetry(outcome.err) && previous == nil {
			release, releasePlace := releaseFinalization, releaseFinalization
			if request.KeepMemory != nil {
				releaseMemory := request.KeepMemory()
				release = func() { releasePlace(); releaseMemory() }
			}
			s.closeUnconfirmedAuthorization(request.RequestID, snapshot.Claims.KeyID, pending.arguments.AuthorizeBefore, release)
			releaseFinalization = nil
		}
		// The caller left before a statement authorized the request, so the
		// database holds nothing for it, and nobody waits for an answer.
		if errors.Is(outcome.err, context.Canceled) {
			return nil, outcome.err
		}
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, outcome.err)
	}
	row := &outcome.row
	s.organizationRates.learn(snapshot.Claims.OrganizationID, row.RequestsPerSecond)

	s.noteUnknownKey(row.Result, snapshot.Claims.KeyID)
	if outcome.refusal != nil {
		if !row.ConfigCurrent && derefString(row.KeyID) == snapshot.Claims.KeyID {
			s.confirmKeyConfig(apiKeyHash, token, snapshot, false, started)
		}
		return nil, outcome.refusal
	}
	if row.Result != "ok" {
		return nil, fmt.Errorf("unknown hold authorization result: %s", row.Result)
	}
	if !row.names(claims, token) {
		return nil, ErrInvalidAPIKey
	}
	authorization, err := pending.authorization(row)
	if err != nil {
		return nil, err
	}
	authorization.Unmeasured = request.Unmeasured
	if previous != nil {
		authorization.releaseFinalization, authorization.StartAt = previous.releaseFinalization, previous.StartAt
	} else {
		// Ownership follows the accepted request through settlement.
		authorization.releaseFinalization, releaseFinalization = releaseFinalization, nil
	}
	if authorization.UpstreamByok == "" {
		return authorization, ErrByok
	}
	s.confirmKeyConfig(apiKeyHash, token, snapshot, row.ConfigCurrent, started)
	return authorization, authorization.takeCredential(prepared, request.EncryptionKeys, row.UpstreamByokBinding)
}

// pendingAuthorization is what PostgreSQL gets to place the hold of a request that started then.
func (s *Service) pendingAuthorization(apiKeyHash string, claims *APIKeyClaims, request HoldRequest, started time.Time) (*pendingAuthorization, error) {
	token, usage, prepared := request.Token, request.Usage, request.Prepared
	selection := prepared.selection
	// The roots of a policy's sections are covered by the checked source revisions. SQL needs only
	// the root identifier for the selected encrypted provider credential.
	credentialKeyID := ""
	if selection.Mode == "encrypted" && selection.Credential != nil {
		credentialKeyID = selection.Credential.EncryptionKeyID
	}
	selectedPolicy, err := request.Snapshot.PolicyForCredential(request.ProviderKey, prepared.index, request.EncryptionKeys, time.Now())
	if err != nil {
		return nil, err
	}
	limits := make(map[string][]string, len(request.ActiveLimits))
	for _, match := range request.ActiveLimits {
		if match.Source < 0 || match.Source >= len(*selectedPolicy.Versions) {
			return nil, ErrGatewayUnavailable
		}
		id := (*selectedPolicy.Versions)[match.Source].ID
		limits[id] = append(limits[id], match.Name)
	}
	selectionJSON, err := json.Marshal(cachedByok{Mode: selection.Mode, ID: nullableString(selection.ID)})
	if err != nil {
		return nil, ErrGatewayUnavailable
	}
	var upstreamTarget json.RawMessage
	if request.UpstreamTarget != nil {
		if upstreamTarget, err = json.Marshal(request.UpstreamTarget); err != nil {
			return nil, ErrByokTarget
		}
	}
	holdID, err := newUUIDV7String()
	if err != nil {
		return nil, fmt.Errorf("generate hold id: %w", err)
	}
	expiresAt := requestHoldExpiresAt(started.UTC(), request.RequestLifetime)
	// PostgreSQL creates no hold after this time by its own clock, so a close
	// that finds this time passed cannot miss one.
	authorizeBefore := time.Now().Add(authorizeTimeout).Truncate(time.Microsecond)
	pending := &pendingAuthorization{
		arguments: authorizationArguments{
			RequestID:                request.RequestID,
			HoldID:                   holdID,
			ProviderKey:              request.ProviderKey,
			ProductKey:               request.ProductKey,
			EstimatedUpstreamCostUSD: request.EstimatedUpstreamCostUSD,
			EstimatedInputCostUSD:    cmp.Or(request.EstimatedInputCostUSD, ZeroChargeUSD),
			ExpiresAt:                expiresAt,
			HoldParamsHash:           createHoldParamsHash(request.ProviderKey, request.ProductKey, string(upstreamTarget)),
			UpstreamTarget:           upstreamTarget,
			EncryptionKeyID:          nullableString(credentialKeyID),
			AuthorizeBefore:          authorizeBefore,
			ReservedInputTokens:      usage.InputTokens,
			ReservedOutputTokens:     usage.OutputTokens,
			ReservedReasoningTokens:  usage.ReasoningTokens,
			CredentialsGeneration:    request.Snapshot.CredentialsGeneration,
			CachedByok:               selectionJSON,
			PolicyVersions:           selectedPolicy.Versions,
			ActiveLimits:             limits,
			InputTextBytes:           usage.InputTextBytes,
			NodeID:                   nullableString(s.nodeID),
		},
		caller:    callerKey(claims, token),
		waitUntil: authorizeBefore.Add(-authorizeStatementReserve),
		done:      make(chan authorizationOutcome, 1),
	}
	arguments := &pending.arguments
	// SQL finds the key by the ID that the API key's MAC or the token credential names.
	if token != nil {
		arguments.KeyID = &token.KeyID
		arguments.DashboardActorUserID, arguments.DashboardSessionID, arguments.WorkloadIdentityID = token.authority()
	} else if claims != nil {
		arguments.KeyID = &claims.KeyID
	}
	if apiKeyHash != "" {
		arguments.HashedKey = &apiKeyHash
	}
	if !request.Uncounted {
		arguments.ActiveUntil = new(expiresAt.Add(-holdSettlementExpiryBuffer + time.Minute))
	}
	if request.Previous != nil {
		pending.previous = &request.Previous.holdID
		pending.alone = true
	}
	if pending.kind, err = arguments.kind(); err != nil {
		return nil, ErrGatewayUnavailable
	}
	if pending.asks, err = arguments.amounts(); err != nil {
		return nil, fmt.Errorf("estimated cost: %w", err)
	}
	return pending, nil
}

// names reports whether an accepted hold belongs to the key and the user that asked for it.
func (r *authorizeRow) names(claims *APIKeyClaims, token *TokenCredential) bool {
	keyID, userID := derefString(r.KeyID), derefString(r.UserID)
	if token != nil {
		// A dashboard's hold names its member, and a workload's the key's responsible user.
		return keyID == token.KeyID && (token.WorkloadIdentityID != "" || userID == token.ActorUserID)
	}
	return claims != nil && keyID == claims.KeyID && userID == claims.ResponsibleID &&
		derefString(r.OrganizationID) == claims.OrganizationID && equalOptionalString(r.MemberFolderID, claims.MemberFolderID)
}

// authorization is the hold that PostgreSQL placed.
func (p *pendingAuthorization) authorization(row *authorizeRow) (*Authorization, error) {
	billed, err := parseDatabaseMoney(row.AuthorizedBilledCostUSD, "authorized billed cost")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	if row.ByokFeeBPS == nil || *row.ByokFeeBPS < 0 || *row.ByokFeeBPS > 10_000 {
		return nil, fmt.Errorf("%w: authorization states no BYOK fee", ErrGatewayUnavailable)
	}
	authorization := &Authorization{
		holdID: p.arguments.HoldID, AuthorizedBilledCostUSD: billed, ByokFeeBPS: int64(*row.ByokFeeBPS), CreatedAt: derefTime(row.CreatedAt),
		KeyID: derefString(row.KeyID), UserID: derefString(row.UserID), OrganizationID: derefString(row.OrganizationID), MemberFolderID: row.MemberFolderID,
		RequestID: p.arguments.RequestID, ProviderKey: p.arguments.ProviderKey, ProductKey: p.arguments.ProductKey,
		UpstreamByok: derefString(row.UpstreamByok), UpstreamTargetJSON: string(p.arguments.UpstreamTarget),
	}
	if row.WaitMS != nil && *row.WaitMS > 0 {
		// The wait starts at this gateway's clock when the result arrives, a
		// little after PostgreSQL's, so the requests start no faster than
		// PostgreSQL spaced them.
		authorization.StartAt = time.Now().Add(time.Duration(*row.WaitMS) * time.Millisecond)
	}
	return authorization, nil
}

// takeCredential takes the credential that the hold bound, which must be the prepared one.
func (a *Authorization) takeCredential(prepared *PreparedCredential, keys customerkey.Keys, binding *string) error {
	selection := prepared.selection
	credential := selection.Credential
	switch selection.Mode {
	case "stored":
		if credential == nil || credential.ID != a.UpstreamByok || credential.OrganizationID != a.OrganizationID ||
			credential.Provider != a.ProviderKey || !a.takeBinding(selection.Mode, a.ProviderKey, binding) {
			return ErrByok
		}
	case "encrypted":
		if credential == nil || credential.ID != a.UpstreamByok || !keys.Matches(credential.EncryptionKeyID) {
			return customerkey.ErrKey
		}
		if !a.takeBinding(selection.Mode, a.ProviderKey, binding) {
			if a.ProviderKey == "azure" {
				return ErrByok
			}
			return customerkey.ErrKey
		}
	default:
		if a.UpstreamByok != ManagedUpstreamByok || !a.takeBinding("managed", a.ProviderKey, binding) {
			return ErrByok
		}
		return nil
	}
	a.held(credential, prepared.Secret)
	return nil
}

// refusedBy names the resource that a result refused a request for. The result starts with the
// resource's scope.
func refusedBy(result string, id, limit, each *string) RefusedBy {
	if id == nil {
		return RefusedBy{}
	}
	scope, _, _ := strings.Cut(result, "_")
	return RefusedBy{Policy: PolicyName{policy.Scope(scope), *id}, Limit: derefString(limit), Each: derefString(each)}
}

func authorizationResultError(result string, waitMS *int64, by RefusedBy, use limitUse) error {
	if refusal := databaseRefusals[result]; refusal != nil {
		if refusal == ErrInsufficientBalance && waitMS != nil {
			refusal = ErrBalanceHeld
		}
		var err error = refusal
		if by != (RefusedBy{}) {
			err = policyRefusal(refusal, by, use, waitMS)
		}
		if waitMS != nil && *waitMS != neverFits {
			// A reset can be up to 1,000 years away, past the longest Duration.
			delay := time.Duration(math.MaxInt64)
			if *waitMS < int64(delay/time.Millisecond) {
				delay = time.Duration(*waitMS) * time.Millisecond
			}
			return &retryAfterError{err, delay}
		}
		return err
	}
	switch result {
	case "params_mismatch", "authorization_closed", "expired", "hold_not_found":
		// The gateway's own parameters or clock failed these checks, not the caller.
		return fmt.Errorf("%w: authorization %s", ErrGatewayUnavailable, result)
	case "encryption_key_required":
		return customerkey.ErrKey
	case "config_stale":
		return ErrAPIKeyConfigStale
	case "invalid_amount":
		return errors.New("invalid estimated upstream cost")
	default:
		return nil
	}
}

func tokenAdmissionKey(credential *TokenCredential) string {
	if credential == nil {
		return ""
	}
	if credential.WorkloadIdentityID != "" {
		return "workload:" + credential.WorkloadIdentityID
	}
	// A dashboard credential's KeyID is an unsigned database selector and cannot scope local
	// admission.
	return "dashboard:" + credential.ActorUserID + ":" + credential.SessionID
}

func durationOrDefault(value time.Duration, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func requestHoldExpiresAt(now time.Time, requestLifetime time.Duration) time.Time {
	return now.Add(durationOrDefault(requestLifetime, GatewayRequestLifetime) + holdSettlementExpiryBuffer)
}

func ErrorStatus(err error) int {
	var statusError interface{ StatusCode() int }
	if errors.As(err, &statusError) {
		return statusError.StatusCode()
	}
	return 500
}

func newUUIDV7String() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func nullableString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func equalOptionalString(left *string, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func parseDatabaseMoney(value *string, field string) (*money.USD, error) {
	if value == nil {
		return nil, fmt.Errorf("database returned no %s", field)
	}
	parsed, err := ParseUSD(*value)
	if err != nil {
		return nil, fmt.Errorf("database returned an invalid %s: %w", field, err)
	}
	return parsed, nil
}

func derefTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}
