package catalog

import (
	"strings"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/policy"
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
	// ProviderGoogleAIStudio serves the Gemini Developer API, whose keys come from Google AI Studio.
	// Core's Gemini provider runs its requests under this name.
	ProviderGoogleAIStudio schemas.ModelProvider = "google-ai-studio"

	// CoreProviderAWSChatCompletions is the core provider that sends an AWS deployment of a model
	// other than Claude to Bedrock's Chat Completions API in OpenAI's format. Core runs one format
	// for each provider, so this one runs those requests while billing, routing and the adapter
	// keep ProviderAWS.
	CoreProviderAWSChatCompletions schemas.ModelProvider = "aws-bedrock-chat-completions"
	// CoreProviderAWSResponses sends the models of other authors that return their reasoning only on
	// Bedrock's Responses API, Grok and Gemma, to that API in OpenAI's format.
	CoreProviderAWSResponses schemas.ModelProvider = "aws-bedrock-responses"
	// CoreProviderAWSOpenAIResponses sends an AWS deployment of OpenAI's GPT models to OpenAI's
	// Responses API on Bedrock.
	CoreProviderAWSOpenAIResponses schemas.ModelProvider = "aws-bedrock-openai-responses"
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

	// routeGoogleAIStudioGenerateContent is the route to the Gemini Developer API's generateContent.
	routeGoogleAIStudioGenerateContent = "google-ai-studio-generate-content"

	canonicalAuthHeader = "authorization"
)

// CatalogProvider is the catalog provider that a core provider runs requests for.
func CatalogProvider(core schemas.ModelProvider) schemas.ModelProvider {
	switch core {
	case CoreProviderAWSChatCompletions, CoreProviderAWSResponses, CoreProviderAWSOpenAIResponses:
		return ProviderAWS
	case CoreProviderGoogleCloudGenerateContent, CoreProviderGoogleCloudChatCompletions, CoreProviderGoogleCloudMetaResponses,
		CoreProviderGoogleCloudOpenAIResponses:
		return ProviderGoogleCloud
	}
	return core
}

// UsesClaudeWire reports whether the provider serves the deployment over Anthropic's Messages API,
// which bills cache writes by duration and takes a manual thinking budget. Azure, AWS and Google Cloud
// serve Claude over it. Azure and AWS serve other models in OpenAI's format, and Google Cloud
// serves Gemini in its own and the other models in OpenAI's.
func (d Deployment) UsesClaudeWire(provider schemas.ModelProvider) bool {
	switch provider {
	case schemas.Anthropic:
		return true
	case schemas.Azure:
		return d.Upstream.ModelFormat == "Anthropic"
	case ProviderAWS, ProviderGoogleCloud:
		// Every other format has a core provider of its own there.
		return coreProvider(provider, d.RouteID) == provider
	}
	return false
}

// takesMessageEffort reports whether a Claude deployment takes the effort that a system message sets for
// the turns after it. Where Amazon runs Claude, fewer models take one.
func (d Deployment) takesMessageEffort() bool {
	host := schemas.Anthropic
	if d.Hosting == CompanyAmazon {
		host = schemas.Bedrock
	}
	return anthropicprovider.DefaultSupportsMidConversationOutputConfig(host, d.ModelID)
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
	// AuthorID names the author of the model.
	AuthorID string
	RouteID  string
	// Hosting is the company that runs the model: the provider's own, another whose service the
	// provider resells, or HostingUnknown.
	Hosting  string
	Upstream Upstream
	// SupportsCancellation states that the route's streams report the usage so far and that the
	// provider bills a stream that the client stops for no more than its last report.
	SupportsCancellation bool
	// PostQuantumTLS states that a confidential gateway sends the route's requests only over a
	// connection with a post-quantum hybrid key exchange. Without it the connection may use P-384.
	PostQuantumTLS      bool
	Capabilities        Capabilities
	DocumentFormats     DocumentFormats
	InputModalities     []string
	OutputModalities    []string
	ContextWindowTokens int
	MaxInputTokens      int
	MaxOutputTokens     int
	Pricing             Pricing
	Reasoning           string
	ReasoningEfforts    []string
	// ReasoningEffortAliases are the efforts that the model lacks and its author runs as another of
	// its efforts, or as none.
	ReasoningEffortAliases map[string]string
	ReasoningMaxTokens     *ReasoningMaxTokens
	ReasoningSupported     bool
	// ReasoningDefault is what a request that sets no reasoning gets: "none", an effort or
	// "enabled", or nil where no author states it.
	ReasoningDefault *string
	// ReasonsPastOutputLimit says that the model's server counts only the answer against the output limit of a request.
	ReasonsPastOutputLimit bool
	// Sampling says which sampling parameters the deployment accepts on its route. A request's
	// other sampling parameters stay out of what the provider gets (KeepCarriedPreferences).
	Sampling     Sampling
	DataHandling DataHandling
	// HIPAAExcludes are the parts of a request, in the order of requestFeatures, that the business
	// associate agreement behind hipaa-eligible leaves out.
	HIPAAExcludes []string
	// HostedTools are the tools that the route runs for the deployment. Each can only make
	// DataHandling worse, for requests that let the model call it.
	HostedTools map[HostedTool]HostedToolOffer
	// AccountOptions are the options of the provider that reach the deployment on its route.
	// One that a credential holds sets its facts over DataHandling.
	AccountOptions []AccountOption
	// optionGroups gives the group of each of the provider's options that has one, by its ID.
	optionGroups map[string]string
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

// ReasonsByDefault reports whether the model reasons for a request that sets no reasoning.
func (d Deployment) ReasonsByDefault() bool {
	return d.Reasoning == "required" || d.ReasoningDefault != nil && *d.ReasoningDefault != "none"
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

// CompanyAmazon is Amazon's company, which runs Claude itself in Amazon Bedrock, and CompanyGoogle is Google's, which
// runs Gemini and some of the Claude deployments of Agent Platform.
const (
	CompanyAmazon = "amazon"
	CompanyGoogle = "google"
)

// HostingUnknown stands for a company that a provider does not name, as a hosting or as one that
// requests are shared with.
const HostingUnknown = "unknown"

// Upstream selects what a deployment sends to its provider. Regions are the AWS Regions that can
// call a Bedrock deployment, in the order to try them, or nil where every commercial Region can.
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
	// policyResults returns what the expressions of policies gave for this state's records. A state
	// that no request has used yet has no table.
	policyResults func() *policy.CatalogResults
	// searchedModels holds the models that take a tool search on any of their deployments (SearchesTools).
	searchedModels map[string]bool
	// chains holds the hash of the chain of each deployment on each of its routes.
	chains chainHashes
	// served is the root with the identity of its release, as readers fetch it.
	served Document
	// files holds each file of the root that the release came with, by SHA-512 in hex.
	files     map[string]Document
	modelList modelList
	schedule  []datedState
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

// A compiled deployment holds the facts that hold on all its routes, such as what its provider does
// with a request, and for each route the facts that combine the route with the model and deployment.
type compiledDeployment struct {
	// AccountOptions are the IDs of the provider's account options that reach the deployment, in the
	// provider's order.
	AccountOptions      []string     `json:"accountOptions"`
	ContextWindowTokens int          `json:"contextWindowTokens"`
	DataHandling        DataHandling `json:"dataHandling"`
	// HIPAAExcludes is absent where the agreement leaves out nothing but hosted tools, which state
	// their own certifications.
	HIPAAExcludes    []string `json:"hipaaExcludes,omitempty"`
	Hosting          string   `json:"hosting"`
	MaxInputTokens   int      `json:"maxInputTokens"`
	MaxOutputTokens  int      `json:"maxOutputTokens"`
	ModelID          string   `json:"modelId"`
	OutputModalities []string `json:"outputModalities"`
	Pricing          Pricing  `json:"pricing"`
	// PromptCacheMinimumTokens is the fewest prompt tokens that the provider caches, and
	// ReasoningDefault what a request that sets no reasoning gets. Policies read both, and the
	// gateway sends nothing because of either: the default only tells it whether one of OpenAI's
	// models reasons (ResolvedRequest.reasonsWithoutSampling).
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
	Capabilities Capabilities `json:"capabilities"`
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
	// CustomTools says that the model takes OpenAI's custom tools itself and keeps a call's input to
	// the tool's grammar. Any other model gets them as functions (custom_calls.go).
	CustomTools bool `json:"customTools"`
	// ToolSearch says that the model takes tools that a request defers (defer_loading) and a search that
	// loads them. runsToolSearch says whether its provider runs that search.
	ToolSearch bool `json:"toolSearch"`
	// ProgrammaticToolCalling says that the model writes programs that call the request's tools, which its provider
	// runs, and AsyncTools that the model goes on before a call has its output. Both are true of the form that the
	// deployment's own interface has for it, so whoever sends OpenAI's form asks for the interface too (runsPrograms,
	// takesAsyncTools).
	ProgrammaticToolCalling bool `json:"programmaticToolCalling"`
	AsyncTools              bool `json:"asyncTools"`
	// VideoRead says that the model reads a video piece by piece with OpenAI's video_read tool.
	VideoRead             bool `json:"videoRead"`
	ImplicitPromptCaching bool `json:"implicitPromptCaching"`
	ExplicitPromptCaching bool `json:"explicitPromptCaching"`
	Streaming             bool `json:"streaming"`
	StructuredOutputs     bool `json:"structuredOutputs"`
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
	// Readers show these. A model's limits, modalities, capabilities and minimum retention are
	// defaults that its deployments and their routes already hold.
	Capabilities                shown `json:"capabilities"`
	ContextWindowTokens         shown `json:"contextWindowTokens"`
	DerivedModelIDs             shown `json:"derivedModelIds"`
	InputLimits                 shown `json:"inputLimits"`
	InputModalities             shown `json:"inputModalities"`
	KnowledgeCutoff             shown `json:"knowledgeCutoff"`
	MaxInputTokens              shown `json:"maxInputTokens"`
	MinimumRetentionDays        shown `json:"minimumRetentionDays"`
	OutputModalities            shown `json:"outputModalities"`
	PromptCacheMinimumTokens    shown `json:"promptCacheMinimumTokens"`
	ReasoningDefault            shown `json:"reasoningDefault"`
	ReasoningEffortsByInterface shown `json:"reasoningEffortsByInterface"`
	Sampling                    shown `json:"sampling"`
	Snapshot                    shown `json:"snapshot"`
	Succeeds                    shown `json:"succeeds"`
	SuccessorIDs                shown `json:"successorIds"`
	WeightsURL                  shown `json:"weightsUrl"`

	Aliases  []string `json:"aliases"`
	AuthorID string   `json:"authorId"`
	// BaseModelIDs are the models that the model's weights were made from, nearest first, through
	// every step. OriginAuthorIDs and OriginCountries are the authors of the model and of all these,
	// and the countries of their headquarters. Policies read them, because a team can refuse the
	// weights of an author or a country whoever published them last.
	BaseModelIDs     []string `json:"baseModelIds"`
	OriginAuthorIDs  []string `json:"originAuthorIds"`
	OriginCountries  []string `json:"originCountries"`
	GroupIDs         []string `json:"groupIds"`
	MaxOutputTokens  int      `json:"maxOutputTokens"`
	Name             string   `json:"name"`
	OpenWeights      bool     `json:"openWeights"`
	Reasoning        string   `json:"reasoning"`
	ReasoningEfforts []string `json:"reasoningEfforts"`
	// ReasoningEffortAliases are the efforts that the model lacks and its author runs as another of
	// its efforts, or as none.
	ReasoningEffortAliases map[string]string   `json:"reasoningEffortAliases"`
	ReasoningMaxTokens     *ReasoningMaxTokens `json:"reasoningMaxTokens"`
	ReasonsPastOutputLimit bool                `json:"reasonsPastOutputLimit"`
	// RefusalsRemoved says that the refusals which the model's weights were trained with were removed.
	// Policies read it, because a team can require or forbid such a model.
	RefusalsRemoved bool `json:"refusalsRemoved"`
	// ReleaseDate is nil where the author states none.
	ReleaseDate *string `json:"releaseDate"`
}

type compiledProvider struct {
	// AccountLocations are the places where an account's resources can keep data. A credential
	// narrows storage to its resource's place, which the gateway checks against the catalog's places.
	AccountLocations shown `json:"accountLocations"`
	// AccountOptions are the agreements and settings of a customer's account that change how the
	// provider handles requests. A credential holds the ones that its account has taken up.
	AccountOptions []AccountOption `json:"accountOptions"`
	// optionGroups gives the group of each option that has one, by its ID. The loader derives it.
	optionGroups   map[string]string
	RetirementDate shown    `json:"retirementDate"`
	StogasByok     shown    `json:"stogasByok"`
	StogasManaged  shown    `json:"stogasManaged"`
	Aliases        []string `json:"aliases"`
	// CompanyID names the provider's company, whose headquarters HeadquarteredCountry repeats.
	CompanyID            string `json:"companyId"`
	HeadquarteredCountry string `json:"headquarteredCountry"`
	Name                 string `json:"name"`
	WebsiteURL           shown  `json:"websiteUrl"`
}

type compiledRoute struct {
	// Readers show these. A route's capabilities, modalities and hosted tools are defaults and
	// offers that each deployment's route already holds.
	Capabilities shown `json:"capabilities"`
	Batch        shown `json:"batch"`
	HostedTools  shown `json:"hostedTools"`
	// Endpoint is the URL that every account calls for the route. The gateway calls the hosts
	// in its own code, so a catalog cannot send requests elsewhere.
	Endpoint        shown `json:"endpoint"`
	InputLimits     shown `json:"inputLimits"`
	InputModalities shown `json:"inputModalities"`
	Note            shown `json:"note"`
	Sampling        shown `json:"sampling"`
	// Each deployment states how Stogas serves it, which its routes' answers decide.
	StogasByok    shown `json:"stogasByok"`
	StogasManaged shown `json:"stogasManaged"`

	ID              string          `json:"-"`
	DocumentFormats DocumentFormats `json:"documentFormats"`
	// Interface is the provider's API at the route, and AcceptedInterfaces are the client APIs
	// whose requests the gateway takes on it.
	Interface          string   `json:"interface"`
	AcceptedInterfaces []string `json:"acceptedInterfaces"`
	ProviderID         string   `json:"providerId"`
	// PostQuantumTLS is the key exchange that the catalog requires of the route's connections
	// (Deployment.PostQuantumTLS). No list in the gateway repeats it: each provider call takes
	// the rule of its own route, so a policy that filters on the fact reads what the gateway
	// enforces, and a catalog publication changes both together.
	PostQuantumTLS bool `json:"postQuantumTls"`
	// The day that the provider names for shutting the route down, or for its own end.
	RetirementDate *string `json:"retirementDate"`
	// The provider bills a stream that the client stops for no more than the usage that the
	// stream reported, so a call can stop when its client does.
	SupportsCancellation bool `json:"supportsCancellation"`
}
