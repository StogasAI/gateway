package catalog

import (
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/location"
)

// Route is a client API that the gateway serves. RouteMessages is Anthropic's Messages API, which
// the gateway serves for Claude: it plans and checks a Messages request in its Responses form
// (ResolvedRequest.Messages).
type Route string

const (
	RouteChat           Route                 = "chat-completions"
	RouteResponses      Route                 = "responses"
	RouteMessages       Route                 = "messages"
	ProviderChutes      schemas.ModelProvider = "chutes"
	ProviderAWS         schemas.ModelProvider = "aws"
	ProviderGoogleCloud schemas.ModelProvider = "google-cloud"

	// CoreProviderAWSChatCompletions is the core provider that sends an AWS deployment of a model
	// other than Claude to Bedrock's Chat Completions API in OpenAI's format. Core runs one format
	// for each provider, so this one runs those requests while billing, routing and the adapter
	// keep ProviderAWS.
	CoreProviderAWSChatCompletions schemas.ModelProvider = "aws-bedrock-chat-completions"
	// CoreProviderAWSClaudePlatform sends an AWS deployment that Anthropic runs to Claude Platform
	// on AWS. Its hosts all offer a post-quantum hybrid key exchange and Bedrock's do not, so its
	// connections have their own rule (RequiresPostQuantumTLS).
	CoreProviderAWSClaudePlatform schemas.ModelProvider = "aws-claude-platform-messages"
	// CoreProviderGoogleCloudGenerateContent sends a Google Cloud deployment of Gemini to Agent
	// Platform's generateContent API through core's Gemini provider, as
	// CoreProviderAWSChatCompletions does for AWS.
	CoreProviderGoogleCloudGenerateContent schemas.ModelProvider = "google-cloud-agent-platform-generate-content"
	// CoreProviderGoogleCloudChatCompletions sends a Google Cloud deployment of an open model, which
	// Google runs as a managed API, to Agent Platform's Chat Completions API in OpenAI's format.
	CoreProviderGoogleCloudChatCompletions schemas.ModelProvider = "google-cloud-agent-platform-chat-completions"
	// CoreProviderGoogleCloudMetaResponses sends a Google Cloud deployment of Meta's Muse models to
	// Meta's Responses API on Agent Platform in OpenAI's format.
	CoreProviderGoogleCloudMetaResponses schemas.ModelProvider = "google-cloud-agent-platform-meta-responses"
	// CoreProviderGoogleCloudOpenAIResponses sends a Google Cloud deployment of OpenAI's GPT models
	// to OpenAI's Responses API on Agent Platform.
	CoreProviderGoogleCloudOpenAIResponses schemas.ModelProvider = "google-cloud-agent-platform-openai-responses"

	canonicalAuthHeader = "authorization"
)

// CatalogProvider is the catalog provider that a core provider runs requests for.
func CatalogProvider(core schemas.ModelProvider) schemas.ModelProvider {
	switch core {
	case CoreProviderAWSChatCompletions, CoreProviderAWSClaudePlatform:
		return ProviderAWS
	case CoreProviderGoogleCloudGenerateContent, CoreProviderGoogleCloudChatCompletions, CoreProviderGoogleCloudMetaResponses,
		CoreProviderGoogleCloudOpenAIResponses:
		return ProviderGoogleCloud
	}
	return core
}

// RouteCoreProvider is the core provider that runs a route's requests: the one named after the
// route where the route has its own, and otherwise the route's provider. A route has its own
// where its provider's other routes take another format or another key exchange.
func RouteCoreProvider(routeID string, provider schemas.ModelProvider) schemas.ModelProvider {
	switch core := schemas.ModelProvider(routeID); core {
	case CoreProviderAWSChatCompletions, CoreProviderAWSClaudePlatform, CoreProviderGoogleCloudGenerateContent,
		CoreProviderGoogleCloudChatCompletions, CoreProviderGoogleCloudMetaResponses, CoreProviderGoogleCloudOpenAIResponses:
		return core
	}
	return provider
}

// RequiresPostQuantumTLS says whether a confidential gateway makes a core provider's connections
// only over TLS 1.3 with a post-quantum hybrid key exchange. The gateway sets each core
// provider's connections from it, and a catalog must state the same as the postQuantumTls of
// each route that the core provider runs, so a policy that filters on that fact reads what the
// gateway enforces. Azure's hosts offer no hybrid and Bedrock's offer none in one region, so
// their routes also take P-384 (providerUtils.HybridOrP384KeyExchanges). Every host of Claude
// Platform on AWS offers one, so that route of AWS requires it.
func RequiresPostQuantumTLS(core schemas.ModelProvider) bool {
	if core == CoreProviderAWSClaudePlatform {
		return true
	}
	switch CatalogProvider(core) {
	case schemas.OpenAI, schemas.Anthropic, ProviderChutes, ProviderGoogleCloud:
		return true
	}
	return false
}

// UsesClaudeWire reports whether a provider serves the model over Anthropic's Messages API, which
// bills cache writes by duration and takes a manual thinking budget. Azure, AWS and Google Cloud
// serve Claude over it. Azure and AWS serve other models in OpenAI's format, and Google Cloud
// serves Gemini in its own and the other models in OpenAI's.
func UsesClaudeWire(provider schemas.ModelProvider, modelID string) bool {
	switch provider {
	case schemas.Anthropic:
		return true
	case schemas.Azure, ProviderAWS, ProviderGoogleCloud:
		return schemas.IsAnthropicModel(modelID)
	}
	return false
}

// Interface is the catalog interface that a route serves, such as chat_completions.
func (r Route) Interface() string {
	// Routing reads the interface of each route for each request.
	if r == RouteChat {
		return "chat_completions"
	}
	return strings.ReplaceAll(string(r), "-", "_")
}

// RouteForInterface reads an interface as policies and route.acceptedInterfaces spell it.
func RouteForInterface(name string) (Route, bool) {
	for _, route := range []Route{RouteChat, RouteResponses, RouteMessages} {
		if route.Interface() == name {
			return route, true
		}
	}
	return "", false
}

type Identity struct {
	Sequence uint64 `json:"sequence"`
	Digest   string `json:"digest"`
}

// Serving says how Stogas serves a record: with a customer's own credential for the provider, with
// Stogas's own provider account, or both.
type Serving struct {
	StogasByok    bool `json:"stogasByok"`
	StogasManaged bool `json:"stogasManaged"`
}

// Serves says whether Stogas serves the record at all.
func (s Serving) Serves() bool {
	return s.StogasByok || s.StogasManaged
}

// ServesWith says whether Stogas serves the record with a customer's own credential, or with its
// own account when byok is false.
func (s Serving) ServesWith(byok bool) bool {
	if byok {
		return s.StogasByok
	}
	return s.StogasManaged
}

// Deployment is a deployment as it serves one route.
type Deployment struct {
	ID        string
	ChainHash string
	ModelID   string
	RouteID   string
	// Hosting is the company that runs the model: the provider's own, another whose service the
	// provider resells, or HostingUnknown.
	Hosting  string
	Upstream Upstream
	// SupportsCancellation states that the route's streams report the usage so far and that the
	// provider bills a stream that the client stops for no more than its last report.
	SupportsCancellation bool
	Capabilities         Capabilities
	DocumentFormats      DocumentFormats
	InputModalities      []string
	OutputModalities     []string
	ContextWindowTokens  int
	MaxInputTokens       int
	MaxOutputTokens      int
	Pricing              Pricing
	Reasoning            string
	ReasoningEfforts     []string
	ReasoningMaxTokens   *ReasoningMaxTokens
	ReasoningSupported   bool
	// ReasoningDefault is what a request that sets no reasoning gets: "none", an effort or
	// "enabled", or nil where no author states it.
	ReasoningDefault *string
	// Sampling says which sampling parameters the deployment accepts on its route. A request's
	// other sampling parameters stay out of what the provider gets (KeepCarriedPreferences).
	Sampling     Sampling
	DataHandling DataHandling
	// HostedTools are the tools that the route runs for the deployment. Each can only make
	// DataHandling worse, for requests that let the model call it.
	HostedTools map[HostedTool]HostedToolOffer
	// AccountOptions are the options of the provider that reach the deployment on its route.
	// One that a credential holds sets its facts over DataHandling.
	AccountOptions []AccountOption
	// Locations are the places of the catalog that the deployment belongs to, which say what
	// lies within each data handling location.
	Locations *location.Places
	// RequiredAccountOptions are the account options that the provider serves the deployment
	// only to accounts with. A customer's credential pairs with the deployment only when it
	// holds one of them.
	RequiredAccountOptions []string
	WeightPrecision        string
	Serving
	// snapshot is the catalog state in effect when the request started, so the hold and the
	// charge use the same facts.
	snapshot  *snapshot
	startedAt time.Time
}

type DataHandling struct {
	ProcessingLocation string `json:"processingLocation"`
	StorageLocation    string `json:"storageLocation"`
	EndToEndEncrypted  bool   `json:"endToEndEncrypted"`
	RetentionDays      *int   `json:"retentionDays"`
	// TrainingUse is nil when the provider does not say whether it trains on the data.
	TrainingUse       *bool `json:"trainingUse"`
	ZeroDataRetention bool  `json:"zeroDataRetention"`
	TEE               bool  `json:"tee"`
	TEEVerified       bool  `json:"teeVerified"`
	// IsolatedPromptCache says that the provider keeps each account's prompt cache apart, so that
	// another account cannot learn from cached token counts or response times what this one sent.
	IsolatedPromptCache bool `json:"isolatedPromptCache"`
	// SharedWith lists, in order, each company other than the provider's and the hosting that
	// receives requests, or HostingUnknown for companies that the provider does not name.
	SharedWith []string `json:"sharedWith"`
	// Certifications lists, in the order of policy.Certifications, the audits and authorizations
	// that the company which runs the service names it in. An empty list means that none is known.
	Certifications []string `json:"certifications"`
}

// CompanyAnthropic is Anthropic's company, which runs Claude on its own API and behind the sign-in
// and billing of other providers.
const CompanyAnthropic = "anthropic"

// CompanyAmazon is Amazon's company, which runs Claude itself in Amazon Bedrock.
const CompanyAmazon = "amazon"

// HostingUnknown stands for a company that a provider does not name, as a hosting or as one that
// requests are shared with.
const HostingUnknown = "unknown"

// Upstream selects what a deployment sends to its provider. Regions are the Bedrock Regions of a
// model that runs only in the Region of each request.
type Upstream struct {
	Model          string
	ModelFormat    string
	ModelVersion   string
	ChuteID        string
	GPUCount       *int
	InferenceGeo   string
	Regions        []string
	ReasoningMode  string
	ServiceTier    string
	DeploymentType string
}

type ReasoningMaxTokens struct {
	Maximum int `json:"maximum"`
	Minimum int `json:"minimum"`
}

type Pricing = billing.Pricing
type MeterEstimate = billing.MeterEstimate

// A snapshot is one catalog state of a release. The base state also holds the dated states
// that follow it.
type snapshot struct {
	graph    compiledGraph
	identity Identity
	// modelSelectors maps each model ID and alias to its model, for /v1/models.
	modelSelectors map[string]string
	// index finds the IDs that a request's model field names.
	index *selectorIndex
	// served is the root with the identity of its release, as readers fetch it.
	served []byte
	// parts holds each part of the root that the release came with, by SHA-256 in hex.
	parts    map[string][]byte
	schedule []datedState
	// places are the catalog's locations, and companies its companies, which every state shares.
	places    *location.Places
	companies map[string]company
}

type datedState struct {
	start time.Time
	state *snapshot
}

type compiledGraph struct {
	Authors map[string]compiledAuthor `json:"authors"`
	// A dated state copies the map of each kind that it changes, and deployments are the most
	// numerous and the most often changed, so their map holds pointers.
	Deployments map[string]*compiledDeployment `json:"deployments"`
	Models      map[string]compiledModel       `json:"models"`
	Providers   map[string]compiledProvider    `json:"providers"`
	Routes      map[string]compiledRoute       `json:"routes"`
}

// The root holds each author and provider whole. The gateway tells when records retire, and
// how Stogas serves them, from their deployments, so it skips both.
type compiledAuthor struct {
	Notes          shown    `json:"notes"`
	RetirementDate shown    `json:"retirementDate"`
	StogasByok     shown    `json:"stogasByok"`
	StogasManaged  shown    `json:"stogasManaged"`
	Aliases        []string `json:"aliases"`
	// CompanyID names the author's company, whose headquarters HeadquarteredCountry repeats. Both
	// are unknown for an author whose company no source names.
	CompanyID            string `json:"companyId"`
	HeadquarteredCountry string `json:"headquarteredCountry"`
	Name                 string `json:"name"`
	WebsiteURL           shown  `json:"websiteUrl"`
}

// A compiled deployment holds the facts that hold on all its routes, and for each route the
// facts that combine the route with the model and deployment.
type compiledDeployment struct {
	ContextWindowTokens int      `json:"contextWindowTokens"`
	Hosting             string   `json:"hosting"`
	MaxInputTokens      int      `json:"maxInputTokens"`
	MaxOutputTokens     int      `json:"maxOutputTokens"`
	ModelID             string   `json:"modelId"`
	Notes               shown    `json:"notes"`
	OutputModalities    []string `json:"outputModalities"`
	Pricing             Pricing  `json:"pricing"`
	// PromptCacheMinimumTokens is the fewest prompt tokens that the provider caches, and
	// ReasoningDefault what a request that sets no reasoning gets. Policies read both, and the
	// gateway sends nothing because of either: the default only tells it whether one of OpenAI's
	// models reasons (ResolvedRequest.openAIRefusesSampling).
	PromptCacheMinimumTokens *int                `json:"promptCacheMinimumTokens"`
	Reasoning                string              `json:"reasoning"`
	ReasoningDefault         *string             `json:"reasoningDefault"`
	ReasoningMaxTokens       *ReasoningMaxTokens `json:"reasoningMaxTokens"`
	RetirementDate           *string             `json:"retirementDate"`
	// RequiredAccountOptions are the IDs of the provider's account options of which an account
	// must hold one before the provider serves it the deployment.
	RequiredAccountOptions []string                           `json:"requiredAccountOptions"`
	Routes                 map[string]compiledDeploymentRoute `json:"routes"`
	Serving
	Upstream        compiledUpstream `json:"upstream"`
	WeightPrecision string           `json:"weightPrecision"`
}

type compiledDeploymentRoute struct {
	// AccountOptions are the IDs of the provider's account options that reach the deployment on
	// the route, in the provider's order.
	AccountOptions []string     `json:"accountOptions"`
	Capabilities   Capabilities `json:"capabilities"`
	ChainHash      string       `json:"chainHash"`
	DataHandling   DataHandling `json:"dataHandling"`
	// DocumentFormats are the route's document formats that the provider reads for the deployment's
	// model, which can be fewer than the route's.
	DocumentFormats DocumentFormats `json:"documentFormats"`
	// HostedTools are the tools that the route runs for this deployment, each with its call meters.
	HostedTools map[HostedTool]HostedToolOffer `json:"hostedTools"`
	// InputLimits are the provider's limits on a request and its files. The provider enforces
	// them, and policies read them.
	InputLimits     InputLimits `json:"inputLimits"`
	InputModalities []string    `json:"inputModalities"`
	// Pricing holds every meter that the deployment bills on the route: the deployment's own
	// and the call meters of the route's hosted tools. The loader derives it.
	Pricing          Pricing  `json:"-"`
	ReasoningEfforts []string `json:"reasoningEfforts"`
	// Sampling says which sampling parameters the deployment accepts on the route. Policies read
	// it, and the gateway sends the deployment only those (ResolvedRequest.KeepCarriedPreferences).
	Sampling Sampling `json:"sampling"`
}

// InputLimits holds each limit in bytes before encoding, or nil where the provider states none.
// URLBytes is the largest file that the provider fetches from a URL.
type InputLimits struct {
	Audio        MediaLimits    `json:"audio"`
	Documents    DocumentLimits `json:"documents"`
	Images       ImageLimits    `json:"images"`
	RequestBytes *int           `json:"requestBytes"`
	URLBytes     *int           `json:"urlBytes"`
	Video        MediaLimits    `json:"video"`
}

// MediaLimits are the limits on a request's audio or video, where Seconds is the longest that its
// files hold together.
type MediaLimits struct {
	Bytes      *int `json:"bytes"`
	Count      *int `json:"count"`
	Seconds    *int `json:"seconds"`
	TotalBytes *int `json:"totalBytes"`
}

type DocumentLimits struct {
	Bytes      *int `json:"bytes"`
	Count      *int `json:"count"`
	Pages      *int `json:"pages"`
	TotalBytes *int `json:"totalBytes"`
}

type ImageLimits struct {
	Bytes      *int `json:"bytes"`
	Count      *int `json:"count"`
	Pixels     *int `json:"pixels"`
	TotalBytes *int `json:"totalBytes"`
}

// Sampling says, for each parameter, whether a value other than the default is accepted in at
// least one reasoning setting.
type Sampling struct {
	FrequencyPenalty  bool `json:"frequencyPenalty"`
	LogitBias         bool `json:"logitBias"`
	PresencePenalty   bool `json:"presencePenalty"`
	RepetitionPenalty bool `json:"repetitionPenalty"`
	Seed              bool `json:"seed"`
	Temperature       bool `json:"temperature"`
	TopK              bool `json:"topK"`
	TopP              bool `json:"topP"`
}

type Capabilities struct {
	FunctionCalling         bool `json:"functionCalling"`
	ParallelFunctionCalling bool `json:"parallelFunctionCalling"`
	ImplicitPromptCaching   bool `json:"implicitPromptCaching"`
	ExplicitPromptCaching   bool `json:"explicitPromptCaching"`
	Streaming               bool `json:"streaming"`
	StructuredOutputs       bool `json:"structuredOutputs"`
	SystemMessages          bool `json:"systemMessages"`
	// ToolChoice says that the model calls the tool that tool_choice requires or names, and
	// ToolChoiceNone that it calls none and writes no call under tool_choice none.
	ToolChoice     bool `json:"toolChoice"`
	ToolChoiceNone bool `json:"toolChoiceNone"`
	// ToolResultImages and ToolResultDocuments say that a tool result takes the images and the
	// documents that a user message takes.
	ToolResultImages    bool `json:"toolResultImages"`
	ToolResultDocuments bool `json:"toolResultDocuments"`
}

type compiledUpstream struct {
	Model          string   `json:"model"`
	ModelFormat    string   `json:"modelFormat,omitempty"`
	ModelVersion   string   `json:"modelVersion,omitempty"`
	ChuteID        string   `json:"chuteId,omitempty"`
	GPUCount       *int     `json:"gpuCount,omitempty"`
	InferenceGeo   string   `json:"inferenceGeo,omitempty"`
	Regions        []string `json:"regions,omitempty"`
	ReasoningMode  string   `json:"reasoningMode,omitempty"`
	ServiceTier    string   `json:"serviceTier"`
	DeploymentType string   `json:"deploymentType,omitempty"`
}

type compiledModel struct {
	// Readers show these. A model's limits, modalities and capabilities are defaults that its
	// deployments and their routes already hold.
	Capabilities                shown `json:"capabilities"`
	ContextWindowTokens         shown `json:"contextWindowTokens"`
	InputLimits                 shown `json:"inputLimits"`
	InputModalities             shown `json:"inputModalities"`
	KnowledgeCutoff             shown `json:"knowledgeCutoff"`
	MaxInputTokens              shown `json:"maxInputTokens"`
	Notes                       shown `json:"notes"`
	OutputModalities            shown `json:"outputModalities"`
	PromptCacheMinimumTokens    shown `json:"promptCacheMinimumTokens"`
	ReasoningDefault            shown `json:"reasoningDefault"`
	ReasoningEffortsByInterface shown `json:"reasoningEffortsByInterface"`
	Sampling                    shown `json:"sampling"`
	Snapshot                    shown `json:"snapshot"`
	Succeeds                    shown `json:"succeeds"`
	SuccessorIDs                shown `json:"successorIds"`
	WeightsURL                  shown `json:"weightsUrl"`

	Aliases         []string `json:"aliases"`
	AuthorID        string   `json:"authorId"`
	GroupIDs        []string `json:"groupIds"`
	MaxOutputTokens int      `json:"maxOutputTokens"`
	// MinimumRetentionDays is the retention that the model's developer requires wherever the
	// model runs. The catalog's build applies it to every record, and readers show it.
	MinimumRetentionDays *int                `json:"minimumRetentionDays"`
	Name                 string              `json:"name"`
	OpenWeights          bool                `json:"openWeights"`
	Reasoning            string              `json:"reasoning"`
	ReasoningEfforts     []string            `json:"reasoningEfforts"`
	ReasoningMaxTokens   *ReasoningMaxTokens `json:"reasoningMaxTokens"`
	// RefusalsRemoved says that the model's publisher removed the refusals of the model that it
	// comes from. Policies read it, because a team can require or forbid such a model.
	RefusalsRemoved bool   `json:"refusalsRemoved"`
	ReleaseDate     string `json:"releaseDate"`
}

type compiledProvider struct {
	// AccountLocations are the places where an account's resources can keep data. A credential
	// narrows storage to its resource's place, which the gateway checks against the catalog's places.
	AccountLocations shown `json:"accountLocations"`
	// AccountOptions are the agreements and settings of a customer's account that change how the
	// provider handles requests. A credential holds the ones that its account has taken up.
	AccountOptions []AccountOption `json:"accountOptions"`
	Notes          shown           `json:"notes"`
	RetirementDate shown           `json:"retirementDate"`
	StogasByok     shown           `json:"stogasByok"`
	StogasManaged  shown           `json:"stogasManaged"`
	Aliases        []string        `json:"aliases"`
	// CompanyID names the provider's company, whose headquarters HeadquarteredCountry repeats.
	CompanyID            string `json:"companyId"`
	HeadquarteredCountry string `json:"headquarteredCountry"`
	Name                 string `json:"name"`
	WebsiteURL           shown  `json:"websiteUrl"`
}

type compiledRoute struct {
	// Readers show these. A route's capabilities, data handling, modalities and hosted tools
	// are defaults and offers that each deployment's route already holds.
	Capabilities shown `json:"capabilities"`
	DataHandling shown `json:"dataHandling"`
	Batch        shown `json:"batch"`
	HostedTools  shown `json:"hostedTools"`
	// Endpoint is the URL that every account calls for the route. The gateway calls the hosts
	// in its own code, so a catalog cannot send requests elsewhere.
	Endpoint        shown `json:"endpoint"`
	InputLimits     shown `json:"inputLimits"`
	InputModalities shown `json:"inputModalities"`
	Notes           shown `json:"notes"`
	Sampling        shown `json:"sampling"`
	// Each deployment states how Stogas serves it, which its routes' answers decide.
	StogasByok    shown `json:"stogasByok"`
	StogasManaged shown `json:"stogasManaged"`

	ID              string          `json:"-"`
	DeploymentIDs   []string        `json:"-"`
	DocumentFormats DocumentFormats `json:"documentFormats"`
	// Interface is the provider's API at the route, and AcceptedInterfaces are the client APIs
	// whose requests the gateway takes on it.
	Interface          string   `json:"interface"`
	AcceptedInterfaces []string `json:"acceptedInterfaces"`
	ProviderID         string   `json:"providerId"`
	// PostQuantumTLS repeats RequiresPostQuantumTLS of the route's core provider for policies and
	// readers.
	PostQuantumTLS bool `json:"postQuantumTls"`
	// The day that the provider names for shutting the route down, or for its own end.
	RetirementDate *string `json:"retirementDate"`
	// The provider bills a stream that the client stops for no more than the usage that the
	// stream reported, so a call can stop when its client does.
	SupportsCancellation bool `json:"supportsCancellation"`
}
