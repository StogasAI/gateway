package billing

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

// ProviderAttempt is one provider call. Deployment is the ID of the deployment that CatalogChainHash
// is a chain of: the hash fixes the terms of the call, and the ID stays the same when they change, so
// a reader groups calls by it. ProviderRequestID is the ID from the provider's response
// headers, which its support asks for. ProviderResponseID is the ID of the provider's reply, which
// the client also received. ProviderModel is the model that the provider reported serving.
// ProviderAttestation holds what the gateway verified about the provider's machine before it sent
// the call there, as facts that the provider's transport names, and is null for a provider whose
// machines the gateway does not attest.
// ReservedCapacity is true when the provider reported that capacity which the credential's account
// reserved ran the call, which the account paid for ahead.
type ProviderAttempt struct {
	CatalogChainHash         NullableString `json:"catalog_chain_hash"`
	ResolvedCatalogChainHash NullableString `json:"resolved_catalog_chain_hash"`
	Provider                 NullableString `json:"provider"`
	Deployment               NullableString `json:"deployment"`
	Status                   string         `json:"status"`
	StatusCode               *int           `json:"status_code"`
	ErrorCode                NullableString `json:"error_code"`
	StartMS                  uint32         `json:"start_ms"`
	LatencyMS                uint32         `json:"latency_ms"`
	// TTFCMS, TTFTMS and TTFATMS are how long after the call's start a stream's first output of any kind, its first
	// token and its first answer token arrived. Each is null without a stream or without such output.
	TTFCMS              *uint32           `json:"ttfc_ms"`
	TTFTMS              *uint32           `json:"ttft_ms"`
	TTFATMS             *uint32           `json:"ttfat_ms"`
	OutputObserved      bool              `json:"output_observed"`
	ProviderRequestID   NullableString    `json:"provider_request_id"`
	ProviderResponseID  NullableString    `json:"provider_response_id"`
	ProviderModel       NullableString    `json:"provider_model"`
	ProviderAttestation map[string]string `json:"provider_attestation"`
	FinishReason        NullableString    `json:"finish_reason"`
	// DroppedParams names, in order, what the deployment got the request without
	// (catalog.ResolvedRequest.DroppedParams), and is an empty list when it got everything.
	DroppedParams []string `json:"dropped_params"`
	// CappedParams names, in order, the parameters that a cap of the request's policies lowered
	// (catalog.ResolvedRequest.CappedParams), and is an empty list when none did.
	CappedParams     []string `json:"capped_params"`
	Byok             *string  `json:"byok"`
	ReservedCapacity bool     `json:"reserved_capacity"`
	// AccountOptions are the options of the credential's provider account that changed the facts
	// of the call, and an empty list when none did.
	AccountOptions []string `json:"account_options"`
	// DataHandling is what the catalog states of where the call sent and kept content: the
	// deployment's facts with the credential's options, storage and the hosted tools that the
	// request's content reached, or, for a whole reply, those that it called. Null for a call
	// without a deployment.
	DataHandling json.RawMessage `json:"data_handling"`
}

// SkippedCandidate is a deployment and credential that the gateway tried for the request without a
// call to its provider: its limits, its credential's state or its preparation refused it, its earlier
// calls failed, or the call never reached the provider. The code and status are those that a request
// with this candidate alone would have got. Byok is as in ProviderAttempt.
type SkippedCandidate struct {
	Deployment string  `json:"deployment"`
	Byok       *string `json:"byok"`
	EventError
}

// NullableString is a value of a provider call that the gateway may not know. The record writes
// null for it, so every call has the same keys and no reader must tell an absent key, an empty
// string and null apart.
type NullableString string

func (s NullableString) MarshalJSON() ([]byte, error) {
	if s == "" {
		return []byte("null"), nil
	}
	return json.Marshal(string(s))
}

func (s *NullableString) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		*s = ""
		return nil
	}
	return json.Unmarshal(raw, (*string)(s))
}

// RequestPerformance records the request's own times on the request clock.
// Provider attempts hold the provider calls' starts and durations.
type RequestPerformance struct {
	TotalMS uint32 `json:"total_ms"`
	// GatewayUS is the gateway's own time outside provider calls, without waits and the processing of the content.
	GatewayUS uint32 `json:"gateway_us"`
	// RateLimitWaitMS is how long the platform request rate held the first
	// provider call, which starts when the wait ends.
	RateLimitWaitMS uint32 `json:"rate_limit_wait_ms"`
	// TTFTMS is when the client got the first that the model wrote, which can be reasoning or a hosted
	// tool's call, and TTFATMS when it got the first answer, after everything that held them. Each is
	// null without a stream or without such output.
	TTFTMS  *uint32 `json:"ttft_ms"`
	TTFATMS *uint32 `json:"ttfat_ms"`
	// ToolCalls are the response's first tool calls in output order, and AnsweredCalls are the
	// IDs of the calls that the request's input answers after the latest model turn. A later
	// request's AnsweredCalls name the calls of this one that its client ran.
	ToolCalls     []ToolCall `json:"tool_calls,omitempty"`
	AnsweredCalls []string   `json:"answered_calls,omitempty"`
}

type EventError struct {
	Code   string `json:"code"`
	Status int    `json:"status"`
	RefusedBy
}

const RequestLogSchemaVersion uint8 = 1

type RequestEvent struct {
	SchemaVersion  uint8       `json:"schema_version"`
	RequestID      string      `json:"request_id"`
	CreatedAt      string      `json:"created_at"`
	LastRequestAt  string      `json:"last_request_at"`
	RequestCount   uint32      `json:"request_count"`
	GatewayError   *EventError `json:"gateway_error"`
	APIKeyID       string      `json:"api_key_id"`
	MemberFolderID *string     `json:"member_folder_id"`
	MemberID       string      `json:"member_id"`
	OrganizationID string      `json:"organization_id"`
	// Authentication is how the request proved that it may use its key: with its secret, a
	// workload identity or a dashboard session. WorkloadIdentityID names the workload identity,
	// or is empty.
	Authentication     string `json:"authentication"`
	WorkloadIdentityID string `json:"workload_identity_id"`
	// Interface is the API that the client called, as policies spell it.
	Interface string `json:"interface"`
	// Stream is true when the request body asked for a stream.
	Stream bool `json:"stream"`
	// RequestedModels are the models that the request named, as it wrote them and in its order, whether or not the
	// catalog knows them. Attempts name what ran.
	RequestedModels         []string          `json:"requested_models"`
	RequestParams           RequestParams     `json:"request_params"`
	SessionID               string            `json:"session_id"`
	TraceID                 string            `json:"trace_id"`
	EncryptionKeyIDs        []string          `json:"encryption_key_ids"`
	MissingEncryptionKeyIDs []string          `json:"missing_encryption_key_ids"`
	Metadata                map[string]string `json:"metadata"`
	// AppTitle and AppURL name the application that sent the request, as its attribution
	// headers give it; each is empty when absent.
	AppTitle string `json:"app_title"`
	AppURL   string `json:"app_url"`
	// UserAgent names the program that sent the request, with its version, as its User-Agent header gives it.
	UserAgent string `json:"user_agent"`
	// AgentID names the agent of the session that sent the request, empty for the main
	// conversation; ParentAgentID names the agent that started it, empty for the main
	// conversation; AgentName is the agent's kind or name, empty when the client sends none.
	AgentID       string `json:"agent_id"`
	ParentAgentID string `json:"parent_agent_id"`
	AgentName     string `json:"agent_name"`
	Transport     string `json:"transport"`
	// KeyExchange names the key exchange of the connection or encrypted session.
	KeyExchange string `json:"key_exchange"`
	// ClientCountry is the catalog's country of the client's address, or unknown. Records hold no
	// address: a country does not identify a person, and a signed record cannot be erased.
	ClientCountry     string                `json:"client_country"`
	ClientStopMS      *uint32               `json:"client_stop_ms"`
	CatalogVersion    *uint64               `json:"catalog_version"`
	PolicyVersions    *LoggedPolicyVersions `json:"policy_versions"`
	ReportOnlyRules   []ReportOnlyRule      `json:"report_only_rules"`
	SkippedCandidates []SkippedCandidate    `json:"skipped_candidates"`
	ProviderAttempts  []ProviderAttempt     `json:"provider_attempts"`
	NodeID            string                `json:"node_id"`
	Performance       RequestPerformance    `json:"performance"`
	Usage             RequestUsage          `json:"usage"`
	Processing        processing.Metrics    `json:"content_processing,omitzero"`
	GatewayVersion    string                `json:"gateway_version"`
	// LogBatch names the signed batch that holds this row and the row's leaf in it, or
	// is null when no boot key signs the gateway's rows.
	LogBatch *LogPosition `json:"log_batch"`
	// ReceiptCommitments commit the request's content when the caller asked for a receipt
	// or sent a proof key. A receipt in the response's Stogas metadata holds the same ones.
	ReceiptCommitments *ReceiptCommitments `json:"receipt_commitments"`
}

// Outcome is how the request ended, as Analytics groups requests: the
// gateway_request_hours rollup in ClickHouse derives the same value from the
// same fields.
func (e *RequestEvent) Outcome() string {
	status := ""
	if n := len(e.ProviderAttempts); n > 0 {
		status = e.ProviderAttempts[n-1].Status
	}
	failed := e.GatewayError != nil && e.GatewayError.Code != ""
	switch {
	case failed && len(e.ProviderAttempts) == 0:
		return "rejected"
	case failed:
		return "failed"
	case e.ClientStopMS != nil:
		return "cancelled"
	case status == "" || status == "unknown":
		return "unknown"
	case status == "success":
		return "success"
	}
	return "failed"
}

// Paid is whether the organization has paid for the settled request: its credit has, or a provider has
// answered on a key of its own, which that provider charges for.
func (e *RequestEvent) Paid() bool {
	billed, err := ParseUSD(e.Usage.BilledCostUSD)
	return err == nil && billed.Sign() > 0 || e.Outcome() == "success"
}

// LogPosition is a row's place in its boot's signed log batches.
type LogPosition struct {
	Sequence uint32 `json:"sequence"`
	Index    uint32 `json:"index"`
}

// ReceiptCommitments are the lowercase hex commitments that a receipt signs. Only a Responses
// stream has one to its events, because its response is the last event's alone.
type ReceiptCommitments struct {
	Request  string `json:"request"`
	Response string `json:"response"`
	Events   string `json:"events,omitempty"`
}

// RequestParams records the parameters that control what the model generates,
// as the gateway prepared them for the provider. It never holds content, tool
// definitions, identifiers or metadata. The request type records streaming, the
// deployment chain records the service tier that ran, speed, region and reasoning
// mode, and usage records caching. Clients choose these values, so the log leaves out a
// value that is long, not printable ASCII, or a number JavaScript would round.
type RequestParams struct {
	MaxOutputTokens    *int     `json:"max_output_tokens,omitempty"`
	ReasoningEnabled   *bool    `json:"reasoning_enabled,omitempty"`
	ReasoningEffort    string   `json:"reasoning_effort,omitempty"`
	ReasoningMaxTokens *int     `json:"reasoning_max_tokens,omitempty"`
	ReasoningSummary   string   `json:"reasoning_summary,omitempty"`
	ReasoningDisplay   string   `json:"reasoning_display,omitempty"`
	TaskBudgetTokens   *int     `json:"task_budget_tokens,omitempty"`
	Temperature        *float64 `json:"temperature,omitempty"`
	TopP               *float64 `json:"top_p,omitempty"`
	TopK               *int     `json:"top_k,omitempty"`
	FrequencyPenalty   *float64 `json:"frequency_penalty,omitempty"`
	PresencePenalty    *float64 `json:"presence_penalty,omitempty"`
	RepetitionPenalty  *float64 `json:"repetition_penalty,omitempty"`
	Seed               *int     `json:"seed,omitempty"`
	Logprobs           *bool    `json:"logprobs,omitempty"`
	TopLogprobs        *int     `json:"top_logprobs,omitempty"`
	Verbosity          string   `json:"verbosity,omitempty"`
	ResponseFormat     string   `json:"response_format,omitempty"`
	Include            []string `json:"include,omitempty"`
	ToolChoice         string   `json:"tool_choice,omitempty"`
	ParallelToolCalls  *bool    `json:"parallel_tool_calls,omitempty"`
	MaxToolCalls       *int     `json:"max_tool_calls,omitempty"`
	Truncation         string   `json:"truncation,omitempty"`
	// ServiceTier is the tier that the request asked for, which can differ from the tier of the
	// deployment that ran, because Fast and Ultrafast run lower where a route lacks them.
	ServiceTier string `json:"service_tier,omitempty"`
	// The OpenAI cyber access program that the gateway sent.
	CyberAccessProgram string `json:"cyber_access_program,omitempty"`
	// HostedTools are the hosted tools that the request let the model call, whose data
	// handling joined the deployment's.
	HostedTools []string `json:"hosted_tools,omitempty"`
	// Tools are the tools that the request offered (OfferedTools), and ToolCount counts them when
	// the log names only the first.
	Tools     []Tool  `json:"tools,omitempty"`
	ToolCount *uint32 `json:"tool_count,omitempty"`
	// PromptCaching is the lifetime of the cache entries that the gateway asked the provider for,
	// because the request set nothing about caching.
	PromptCaching string `json:"prompt_caching,omitempty"`
	// ProviderState names the fields that kept or read state in the customer's provider account:
	// store when the provider got store: true, previous_response_id, conversation,
	// vector_store_ids when a file search read vector stores, container when the request let code
	// interpreter or a hosted shell run in one, image_generation_call when the input sent back a
	// generated image by its ID, and vertex_ai_search when Agent Search read a data store or a
	// search app.
	ProviderState []string `json:"provider_state,omitempty"`
}

// A request's metadata follows OpenAI's: up to 16 pairs, with keys up to 64
// bytes and values up to 512 bytes. A session ID follows OpenRouter's limit of
// 256 characters, counted in bytes.
const (
	MaxMetadataEntries    = 16
	MaxMetadataKeyBytes   = 64
	MaxMetadataValueBytes = 512
	MaxSessionIDBytes     = 256
)

// MaxRequestedModelsBytes bounds the names of a record's requested models as JSON. It fits the
// longest model expression, or a full list of ordinary names. MaxUserAgentBytes fits what programs
// and browsers send.
const (
	MaxRequestedModelsBytes = 2048
	MaxUserAgentBytes       = 256
)

const (
	// Parameters are short words, and an include list names a few response parts, so these
	// bounds keep them far below the log limit.
	maxParamBytes  = 64
	maxParamValues = 16
	// maxExactJSONInteger is the largest integer that JavaScript reads exactly.
	maxExactJSONInteger = 1<<53 - 1
)

func ChatRequestParams(params *schemas.ChatParameters) RequestParams {
	if params == nil {
		return RequestParams{}
	}
	sent := RequestParams{
		MaxOutputTokens:   paramInt(params.MaxCompletionTokens),
		Temperature:       paramFloat(params.Temperature),
		TopP:              paramFloat(params.TopP),
		TopK:              paramInt(params.TopK),
		FrequencyPenalty:  paramFloat(params.FrequencyPenalty),
		PresencePenalty:   paramFloat(params.PresencePenalty),
		Seed:              paramInt(params.Seed),
		Logprobs:          paramValue(params.LogProbs),
		TopLogprobs:       paramInt(params.TopLogProbs),
		Verbosity:         paramText(derefString(params.Verbosity)),
		ParallelToolCalls: paramValue(params.ParallelToolCalls),
	}
	if reasoning := params.Reasoning; reasoning != nil {
		sent.ReasoningEnabled = paramValue(reasoning.Enabled)
		sent.ReasoningEffort = paramText(derefString(reasoning.Effort))
		sent.ReasoningMaxTokens = paramInt(reasoning.MaxTokens)
		sent.ReasoningDisplay = paramText(derefString(reasoning.Display))
	}
	if params.TaskBudget != nil {
		sent.TaskBudgetTokens = paramInt(&params.TaskBudget.Total)
	}
	if params.ResponseFormat != nil {
		format, _ := (*params.ResponseFormat).(map[string]any)
		formatType, _ := format["type"].(string)
		sent.ResponseFormat = paramText(formatType)
	}
	var offered OfferedTools
	offered.AddChatTools(params.Tools)
	offered.Record(&sent)
	if choice := params.ToolChoice; choice != nil {
		if choice.ChatToolChoiceStruct != nil {
			sent.ToolChoice = paramText(string(choice.ChatToolChoiceStruct.Type))
		} else {
			sent.ToolChoice = paramText(derefString(choice.ChatToolChoiceStr))
		}
	}
	addExtraParams(&sent, params.ExtraParams)
	return sent
}

func ResponsesRequestParams(params *schemas.ResponsesParameters) RequestParams {
	if params == nil {
		return RequestParams{}
	}
	sent := RequestParams{
		MaxOutputTokens:   paramInt(params.MaxOutputTokens),
		Temperature:       paramFloat(params.Temperature),
		TopP:              paramFloat(params.TopP),
		FrequencyPenalty:  paramFloat(params.FrequencyPenalty),
		PresencePenalty:   paramFloat(params.PresencePenalty),
		TopLogprobs:       paramInt(params.TopLogProbs),
		Include:           paramTexts(params.Include),
		ParallelToolCalls: paramValue(params.ParallelToolCalls),
		MaxToolCalls:      paramInt(params.MaxToolCalls),
		Truncation:        paramText(derefString(params.Truncation)),
	}
	if reasoning := params.Reasoning; reasoning != nil {
		sent.ReasoningEffort = paramText(derefString(reasoning.Effort))
		sent.ReasoningMaxTokens = paramInt(reasoning.MaxTokens)
		sent.ReasoningSummary = paramText(derefString(reasoning.Summary))
	}
	if programs := params.AccessPrograms; programs != nil {
		sent.CyberAccessProgram = derefString(programs.Cyber)
	}
	if text := params.Text; text != nil {
		sent.Verbosity = paramText(derefString(text.Verbosity))
		if text.Format != nil {
			sent.ResponseFormat = paramText(text.Format.Type)
		}
	}
	if choice := params.ToolChoice; choice != nil {
		if choice.ResponsesToolChoiceStruct != nil {
			sent.ToolChoice = paramText(string(choice.ResponsesToolChoiceStruct.Type))
		} else {
			sent.ToolChoice = paramText(derefString(choice.ResponsesToolChoiceStr))
		}
	}
	addExtraParams(&sent, params.ExtraParams)
	return sent
}

// addExtraParams reads the parameters that Bifrost keeps apart from the typed ones:
// top_k and task_budget on Responses, and the repetition penalty.
func addExtraParams(sent *RequestParams, extra map[string]any) {
	if budget, ok := extra["task_budget"].(map[string]any); ok {
		sent.TaskBudgetTokens = extraInt(budget["total"])
	}
	if topK := extraInt(extra["top_k"]); topK != nil {
		sent.TopK = topK
	}
	if penalty, ok := extra["repetition_penalty"].(float64); ok {
		sent.RepetitionPenalty = paramFloat(&penalty)
	}
}

// extraInt reads an integer extra parameter: decoded JSON holds float64, and
// values the gateway sets hold int.
func extraInt(value any) *int {
	switch value := value.(type) {
	case float64:
		if value != math.Trunc(value) || math.Abs(value) > maxExactJSONInteger {
			return nil
		}
		number := int(value)
		return &number
	case int:
		return paramInt(&value)
	}
	return nil
}

// paramValue copies a parameter, so later changes to the request never reach
// the log.
func paramValue[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// paramFloat copies a sampling parameter up to the integer that JavaScript reads exactly. Go
// writes a larger float below 10^21 as an integer, which a record cannot hold, and no provider
// samples with such a value.
func paramFloat(value *float64) *float64 {
	if value == nil || !(math.Abs(*value) <= maxExactJSONInteger) {
		return nil
	}
	return paramValue(value)
}

func paramInt(value *int) *int {
	if value == nil || *value > maxExactJSONInteger || *value < -maxExactJSONInteger {
		return nil
	}
	return paramValue(value)
}

func paramText(value string) string {
	return boundedTelemetryValue(value, maxParamBytes)
}

func paramTexts(values []string) []string {
	if len(values) > maxParamValues {
		return nil
	}
	for _, value := range values {
		if value == "" || paramText(value) != value {
			return nil
		}
	}
	return slices.Clone(values)
}

type RequestUsage struct {
	UpstreamCostUSD       string      `json:"upstream_cost_usd"`
	BilledCostUSD         string      `json:"billed_cost_usd"`
	CacheReadSavingsUSD   *string     `json:"cache_read_savings_usd,omitempty"`
	CacheWriteOverheadUSD *string     `json:"cache_write_overhead_usd,omitempty"`
	Meters                EventMeters `json:"meters"`
}

type EventMeter struct {
	Quantity string  `json:"quantity"`
	RateKey  *string `json:"rate_key,omitempty"`
	RateUSD  *string `json:"rate_usd,omitempty"`
	USD      *string `json:"usd,omitempty"`
}

type EventMeters map[string]EventMeter

// MaxEventMeters is the most meters that one log holds. A gateway's own meter names and the
// rate keys of one deployment in the catalog make the keys, never a client or a provider, and no
// deployment comes near this number. The largest log is measured with this many.
const MaxEventMeters = 64

// The largest log that clients, providers and the catalog can cause is about 182 KiB
// (TestLargestRequestLogFitsTheLimit). Postgres checks its text, with the hold
// binding, against 256 KiB. That text adds a space after each colon and comma, which
// can make the other fields half as long again, and writes a number in exponent
// notation in full, up to 327 bytes for each decimal setting. The offered tools, the
// tool calls and their namespaces, and the servers of MCP calls, about 51 KiB at most,
// are long names with few separators and gain only a few spaces each.
const requestLogMaxEventBytes = 184 * 1024

// encodeRequestRow encodes a row as analytics stores it. It writes missing meters into the
// event as the empty object that the row holds, so an export of the event matches the row.
func encodeRequestRow(event *RequestEvent) (string, error) {
	if event.SchemaVersion != RequestLogSchemaVersion {
		return "", fmt.Errorf("unsupported request log schema version: %d", event.SchemaVersion)
	}
	if event.Usage.Meters == nil {
		event.Usage.Meters = EventMeters{}
	}
	// HTML escaping would write <, > and & in client metadata as six bytes.
	var encoded strings.Builder
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(event); err != nil {
		return "", fmt.Errorf("marshal request log: %w", err)
	}
	row := strings.TrimSuffix(encoded.String(), "\n")
	if len(row) > requestLogMaxEventBytes {
		return "", fmt.Errorf("request log is %d bytes, limit is %d", len(row), requestLogMaxEventBytes)
	}
	return row, nil
}

// withHoldParamsHash adds the hold binding to an encoded row. Settlement checks and removes
// it before the row reaches customer history, so the row that analytics stores is the one
// whose leaf its batch signs.
func withHoldParamsHash(row string, holdParamsHash string) string {
	hash, _ := json.Marshal(holdParamsHash)
	return row[:len(row)-1] + `,"hold_params_hash":` + string(hash) + "}"
}
