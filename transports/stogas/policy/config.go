package policy

import (
	"bytes"
	"cmp"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"mime"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
)

const (
	CompilerVersion = 1
	MaxSorts        = 4
	MaxRetries      = 3
	MaxFallbacks    = 2
	// Without a policy value a request makes one call: no retry and no fallback.
	DefaultFallbacks  = 0
	MaxRequestTimeout = time.Hour
	// Without a policy value only the total limit applies. Models reason for
	// minutes without output, and expiry neither stops nor refunds the call.
	DefaultOutputIdleTimeout = MaxRequestTimeout
	MaxCustomPatternBytes    = 512
)

var (
	ErrInvalidConfig = errors.New("invalid compiled API key configuration")
	redactionPresets = stringSet(
		"email_address",
		"phone_number",
		"social_security_number",
		"credit_card_number",
		"ip_address",
		"api_keys_and_secrets",
		"bank_identifiers",
		"national_identifiers",
		"health_identifiers",
		"hidden_characters",
	)
	nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	// The contract's timeZoneSchema: only UTC and Area/Location names mean the same zone everywhere
	// a policy is read. LoadLocation alone would also take Local, an empty name and abbreviations.
	timeZonePattern = regexp.MustCompile(`^(?:UTC|[A-Z][A-Za-z]*(?:/[A-Za-z0-9_+-]+)+)$`)
)

type Config struct {
	ActiveLimits           []LimitMatch       `json:"-"`
	ActiveEncryptedPlugins []EncryptedPlugins `json:"-"`
	ReportOnlyRules        []ReportOnlyRule   `json:"-"`
	sources                []ScopedSource
	// conditional is set when a rule, a limit or an encrypted plugin waits for Activate.
	conditional bool
	// copiedBytes is the size of the sources that composition copied without
	// the rules and limits that the chain skips.
	copiedBytes      int64
	activated        bool
	requiredSettings Permission
	sortOrigins      []Origin
	requiredSorts    int
	// affinityOrigin names the policy, and for a default its rule, that set Routing.Affinity.
	affinityOrigin         *Origin
	RequiredEncryptionKeys []string   `json:"-"`
	PluginSources          []*Plugins `json:"-"`
	// pluginOrigins locates the policy or the rule of each plugin section.
	pluginOrigins     []Origin
	Access            *Access           `json:"access"`
	Input             *Input            `json:"input,omitempty"`
	Timeouts          *Timeouts         `json:"timeouts,omitempty"`
	CompilerVersion   int               `json:"compilerVersion"`
	Plugins           *Plugins          `json:"plugins"`
	Routing           Routing           `json:"routing"`
	RequestPermission RequestPermission `json:"requestPermission"`
	Schema            string            `json:"schema"`
}

type Input struct {
	ASCIIOnly  bool        `json:"asciiOnly,omitzero"`
	MediaTypes *MediaTypes `json:"mediaTypes,omitempty"`
}

// MaxMediaTypes is how many entries a media type list holds.
const MaxMediaTypes = 64

// MediaTypes limits attachments by media type. An entry is a media type, such as image/png, or
// every type of a class, such as image/*.
type MediaTypes struct {
	// Allow, when present, admits only attachments of its types: an empty list admits none.
	Allow []string `json:"allow,omitzero"`
	// Deny refuses attachments of its types.
	Deny []string `json:"deny,omitzero"`
}

// applies reports whether the input section checks anything.
func (in *Input) applies() bool {
	return in != nil && (in.ASCIIOnly || in.MediaTypes != nil)
}

func (in *Input) validate() error {
	if in == nil || in.MediaTypes == nil {
		return nil
	}
	types := in.MediaTypes
	if types.Allow == nil && types.Deny == nil {
		return configError("input.mediaTypes requires allow or deny")
	}
	for _, list := range []struct {
		name   string
		values []string
	}{{"allow", types.Allow}, {"deny", types.Deny}} {
		if len(list.values) > MaxMediaTypes {
			return configError("input.mediaTypes.%s lists at most %d types", list.name, MaxMediaTypes)
		}
		seen := map[string]bool{}
		for _, value := range list.values {
			if !validMediaTypePattern(value) {
				return configError("input.mediaTypes.%s has %q, which is not a lowercase media type such as image/png or class such as image/*", list.name, value)
			}
			if seen[value] {
				return configError("input.mediaTypes.%s lists %q twice", list.name, value)
			}
			seen[value] = true
		}
	}
	return nil
}

func validMediaTypePattern(value string) bool {
	class, subtype, ok := strings.Cut(value, "/")
	if !ok || len(value) > 255 || value != strings.ToLower(value) || class == "*" {
		return false
	}
	if subtype == "*" {
		value = class + "/x"
	}
	parsed, params, err := mime.ParseMediaType(value)
	return err == nil && len(params) == 0 && parsed == value
}

// mediaTypeMatches reports whether a type or class pattern takes value, which may itself be a
// class such as image/*.
func mediaTypeMatches(pattern, value string) bool {
	return pattern == value || strings.HasSuffix(pattern, "/*") && !strings.HasSuffix(value, "/*") && strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
}

// combine returns the checks of both sections: ASCII where either requires it, the types that
// both allow, and the types that either denies.
func (in *Input) combine(other *Input) *Input {
	if in == nil {
		in = &Input{}
	}
	out := &Input{ASCIIOnly: in.ASCIIOnly || other.ASCIIOnly, MediaTypes: in.MediaTypes}
	if other.MediaTypes == nil {
		return out
	}
	if out.MediaTypes == nil {
		out.MediaTypes = other.MediaTypes
		return out
	}
	a, b := out.MediaTypes, other.MediaTypes
	combined := &MediaTypes{Allow: a.Allow, Deny: sortedUnion(a.Deny, b.Deny)}
	switch {
	case a.Allow == nil:
		combined.Allow = b.Allow
	case b.Allow != nil:
		combined.Allow = []string{}
		for _, x := range a.Allow {
			for _, y := range b.Allow {
				switch {
				case mediaTypeMatches(x, y):
					combined.Allow = append(combined.Allow, y)
				case mediaTypeMatches(y, x):
					combined.Allow = append(combined.Allow, x)
				}
			}
		}
		combined.Allow = sortedUnion(combined.Allow, nil)
	}
	out.MediaTypes = combined
	return out
}

func sortedUnion(a, b []string) []string {
	if a == nil && b == nil {
		return nil
	}
	out := append(append([]string{}, a...), b...)
	sort.Strings(out)
	return slices.Compact(out)
}

// Refuses reports whether the media types refuse an attachment whose class, such as image, and
// full type, such as image/png, are known as far as they are: an empty type is unknown. An
// attachment whose type is unknown is refused wherever its type could decide.
func (m *MediaTypes) Refuses(class, value string) bool {
	if m == nil {
		return false
	}
	could := func(pattern string) bool {
		switch {
		case value != "":
			return mediaTypeMatches(pattern, value)
		case class != "":
			return strings.HasPrefix(pattern, class+"/")
		}
		return true
	}
	for _, pattern := range m.Deny {
		if could(pattern) {
			return true
		}
	}
	if m.Allow == nil {
		return false
	}
	for _, pattern := range m.Allow {
		if value != "" && mediaTypeMatches(pattern, value) || value == "" && class != "" && pattern == class+"/*" {
			return false
		}
	}
	return true
}

type Timeouts struct {
	TotalSeconds      *int `json:"totalSeconds,omitempty"`
	OutputIdleSeconds *int `json:"outputIdleSeconds,omitempty"`
}

func (t *Timeouts) Total() time.Duration {
	if t == nil || t.TotalSeconds == nil {
		return MaxRequestTimeout
	}
	return time.Duration(*t.TotalSeconds) * time.Second
}

func (t *Timeouts) OutputIdle() time.Duration {
	if t == nil || t.OutputIdleSeconds == nil {
		return DefaultOutputIdleTimeout
	}
	return time.Duration(*t.OutputIdleSeconds) * time.Second
}

// The lists admit candidates by the catalog IDs of their author, model and its
// groups, deployment, route and provider. Retries repeat a call to the same
// deployment and credential. Fallbacks move to another pair, so a request
// calls at most three pairs; what failed decides which pair follows. Query
// sorts candidates, and Affinity says which value its random() and balanced
// credential lists draw from. Sorting never adds a deployment that lists,
// filters or credentials exclude.
type Routing struct {
	Authors     *Lists `json:"authors,omitempty"`
	Groups      *Lists `json:"groups,omitempty"`
	Models      *Lists `json:"models,omitempty"`
	Deployments *Lists `json:"deployments,omitempty"`
	Routes      *Lists `json:"routes,omitempty"`
	Providers   *Lists `json:"providers,omitempty"`
	Fallbacks   int    `json:"fallbacks"`
	Query       *Query `json:"query"`
	Retries     int    `json:"retries"`
	// Affinity is "" where no policy sets it, which draws as AffinityConversation does.
	Affinity string `json:"affinity,omitempty"`
	// FallbackOrder is "" where no policy sets it, which orders as FallbackOrderFailure does.
	FallbackOrder string `json:"fallbackOrder,omitempty"`
	// MissingEncryptionKeys is "" where no policy sets it, which leaves a pair out as
	// MissingEncryptionKeysSkip does.
	MissingEncryptionKeys string `json:"missingEncryptionKeys,omitempty"`
}

// Routing affinities. A conversation draws from its session ID, else its prompt cache key,
// so its requests keep to one deployment and account, where the provider keeps their prompt
// cache. None draws from each request's own ID, so every request spreads by weight.
const (
	AffinityConversation = "conversation"
	AffinityNone         = "none"
)

// Conversation reports whether the requests of one conversation share their draw.
func (r *Routing) Conversation() bool { return r.Affinity != AffinityNone }

// Fallback orders: which pair a fallback calls after a pair fails. The routing order ranks the
// pairs either way, and an order only decides which of them wait: the other pairs of the failed
// pair's deployment, route, provider, model or author wait until no pair of another one is left,
// and then follow in routing order.
const (
	// FallbackOrderFailure lets what failed decide: after a failure of the provider account the
	// next pair in routing order follows, and after any other failure the deployment's other
	// pairs wait.
	FallbackOrderFailure = "failure"
	// FallbackOrderCredentials always calls the next pair in routing order, which is the
	// deployment's next credential where the sort leaves a deployment's credentials together.
	FallbackOrderCredentials = "credentials"
	// The other orders always make the pairs of the failed pair's deployment, route, provider,
	// model or author wait. A model's groups are no such level: a model belongs to several, and
	// every candidate of a request for a group shares it.
	FallbackOrderDeployments = "deployments"
	FallbackOrderRoutes      = "routes"
	FallbackOrderProviders   = "providers"
	FallbackOrderModels      = "models"
	FallbackOrderAuthors     = "authors"
)

var fallbackOrders = []string{FallbackOrderFailure, FallbackOrderCredentials, FallbackOrderDeployments,
	FallbackOrderRoutes, FallbackOrderProviders, FallbackOrderModels, FallbackOrderAuthors}

var errFallbackOrder = configError("routing.fallbackOrder must be failure, credentials, deployments, routes, providers, models or authors")

// What a request does about a pair that needs an encryption key that the request did not send.
const (
	// MissingEncryptionKeysSkip leaves the pair out before it takes a fallback slot, as an
	// unmatched filter does, so the request's other pairs serve it.
	MissingEncryptionKeysSkip = "skip"
	// MissingEncryptionKeysFail fails the request with encryption_key_required before any
	// provider call, so a client that forgot a key learns it instead of moving to another
	// credential.
	MissingEncryptionKeysFail = "fail"
)

// FailsMissingKeys reports whether a pair that lacks a key fails the request.
func (r *Routing) FailsMissingKeys() bool {
	return r.MissingEncryptionKeys == MissingEncryptionKeysFail
}

func validMissingEncryptionKeys(value string) bool {
	return value == MissingEncryptionKeysSkip || value == MissingEncryptionKeysFail
}

func validFallbackOrder(value string) bool { return slices.Contains(fallbackOrders, value) }

// routingList is one kind of catalog ID that routing lists take, with the
// permission that sets it.
type routingList struct {
	kind, noun string
	permission Permission
	lists      func(*Routing) **Lists
}

var routingLists = [...]routingList{
	{"authors", "author", permissionAuthors, func(r *Routing) **Lists { return &r.Authors }},
	{"groups", "group", permissionGroups, func(r *Routing) **Lists { return &r.Groups }},
	{"models", "model", permissionModels, func(r *Routing) **Lists { return &r.Models }},
	{"deployments", "deployment", permissionDeployments, func(r *Routing) **Lists { return &r.Deployments }},
	{"routes", "route", permissionRoutes, func(r *Routing) **Lists { return &r.Routes }},
	{"providers", "provider", permissionProviders, func(r *Routing) **Lists { return &r.Providers }},
}

// CandidateIDs are the catalog records that lists can name a candidate by.
type CandidateIDs struct {
	Author string
	// Groups are the model's groups with their ancestors.
	Groups                             []string
	Model, Deployment, Route, Provider string
}

// HasLists reports whether any list of catalog IDs applies.
func (r *Routing) HasLists() bool {
	return slices.ContainsFunc(routingLists[:], func(list routingList) bool { return *list.lists(r) != nil })
}

// Admits reports whether the lists accept a candidate, reading each listed name as names reads
// it. An ID that the catalog in effect does not list matches nothing.
func (r *Routing) Admits(names *Names, ids CandidateIDs) bool {
	return r.AdmitsModel(names, ids.Author, ids.Groups, ids.Model) && r.AdmitsRoute(names, ids.Route, ids.Provider) &&
		r.AdmitsDeployment(names, ids.Deployment)
}

// AdmitsModel reports whether the lists accept a model with its author and groups, as Admits
// does. Lists that refuse one refuse every deployment of the model.
func (r *Routing) AdmitsModel(names *Names, authorID string, groupIDs []string, modelID string) bool {
	return r.Authors.admitsNamed("author", names, authorID) && r.Groups.admitsNamed("group", names, groupIDs...) &&
		r.Models.admitsNamed("model", names, modelID)
}

// AdmitsRoute reports whether the lists accept a route and its provider, as Admits does.
func (r *Routing) AdmitsRoute(names *Names, routeID, providerID string) bool {
	return r.Routes.admitsNamed("route", names, routeID) && r.Providers.admitsNamed("provider", names, providerID)
}

// AdmitsDeployment reports whether the lists accept a deployment, as Admits does.
func (r *Routing) AdmitsDeployment(names *Names, deploymentID string) bool {
	return r.Deployments.admitsNamed("deployment", names, deploymentID)
}

func (r *Routing) validateLists() error {
	for _, list := range routingLists {
		lists := *list.lists(r)
		if lists == nil {
			continue
		}
		setting := "routing." + list.kind
		if err := cmp.Or(checkListTerms(setting+".allow", lists.Allow), checkListTerms(setting+".deny", lists.Deny)); err != nil {
			return err
		}
		if err := lists.validate(setting, list.noun+" ID", "a catalog ID", nodeIDPattern.MatchString); err != nil {
			return err
		}
		lists.resolved = &namedLists{}
	}
	return nil
}

// checkListTerms refuses a term of a request's model field in a list of IDs, such as group:claude
// in routing.models, with what to write: a list already says which kind of record it names.
func checkListTerms(setting string, values []string) error {
	for _, value := range values {
		if kind, id, ok := modelFieldTerm(value); ok {
			list := routingLists[slices.IndexFunc(routingLists[:], func(list routingList) bool { return list.noun == kind })]
			return configError("%s has %q. Write %q in a list of %s", setting, value, id, list.kind)
		}
	}
	return nil
}

type Access struct {
	Schedule   *Schedule `json:"schedule,omitempty"`
	Networks   *Networks `json:"networks,omitempty"`
	Countries  *Lists    `json:"countries,omitempty"`
	Transports *Lists    `json:"transports,omitempty"`
	// KeyExchanges limits requests by the key exchange of their connection or
	// encrypted session, as Transports limits them by its mode.
	KeyExchanges *Lists `json:"keyExchanges,omitempty"`
	// Authentication limits requests by how they proved that they may use the
	// key: its secret, a workload identity or a dashboard session.
	Authentication *Lists `json:"authentication,omitempty"`
	// WorkloadIssuers limits the requests that a workload identity proved by
	// the issuer of the identity's tokens, such as one tenant's.
	WorkloadIssuers *Lists `json:"workloadIssuers,omitempty"`
}

// Schedule limits requests by the time of the week. A request must fall in a
// period of the allow list, when there is one, and in no period of deny.
type Schedule struct {
	Allow []Window `json:"allow,omitzero"`
	Deny  []Window `json:"deny,omitzero"`

	// allows holds the allow list of each policy, and a request must fall in
	// a period of every one. Periods in several time zones, with their
	// daylight saving rules, have no common form to intersect in.
	allows [][]Window
}

// EffectiveSchedule shows composed schedules: the allow lists that a request
// must each fall in, and the periods that any policy denies.
type EffectiveSchedule struct {
	Allow [][]Window `json:"allow,omitzero"`
	Deny  []Window   `json:"deny,omitzero"`
}

// Window is a weekly period in a time zone, from its start up to its end on
// each of its days.
type Window struct {
	Days     []string `json:"days"`
	End      string   `json:"end"`
	Start    string   `json:"start"`
	TimeZone string   `json:"timeZone"`

	endMinute   int
	location    *time.Location
	startMinute int
	weekdays    map[time.Weekday]bool
}

type Plugins struct {
	// Classification keeps an empty list, which replaces the defaults' classifiers.
	Classification []string             `json:"classification,omitzero"`
	Export         *exportconfig.Config `json:"export,omitempty"`
	// Padding keeps a value that pads nothing, which replaces the defaults' padding.
	Padding        *Padding                `json:"padding,omitempty"`
	PromptCaching  string                  `json:"promptCaching,omitempty"`
	Redaction      *Redaction              `json:"redaction,omitempty"`
	Screening      *screeningconfig.Config `json:"screening,omitempty"`
	TextExtraction TextExtraction          `json:"textExtraction,omitempty"`
}

// TextExtraction maps a kind of file to its text extraction mode. A key is a family of files,
// text, office or pdf, or one media type that a family holds, such as text/csv, whose mode then
// decides for its files in place of the family's. A file that no key takes is not set, so a
// later family never applies to a policy that does not name it.
type TextExtraction map[string]string

// Text extraction modes, from the weakest to the strongest: a policy that sets a stronger one
// for a file overrides a weaker one, and off applies to a file that no policy sets.
const (
	// TextExtractionOff sends the file as a file, which only a deployment that reads it takes.
	TextExtractionOff = "off"
	// TextExtractionAuto turns a file into prompt text where the deployment does not read it,
	// or where input checks or redaction must read it.
	TextExtractionAuto = "auto"
	// TextExtractionAlways turns the file into prompt text.
	TextExtractionAlways = "always"
)

var textExtractionModes = []string{TextExtractionOff, TextExtractionAuto, TextExtractionAlways}

// strongerTextExtraction returns the stronger of two modes, where "" is none.
func strongerTextExtraction(a, b string) string {
	if slices.Index(textExtractionModes, b) > slices.Index(textExtractionModes, a) {
		return b
	}
	return a
}

// textExtractionUnits are the families of text extraction. Each combines on its own, so a
// requirement for one family leaves the default of another in place. A media type is a setting
// of its family.
const textExtractionUnits = permissionTextExtraction | permissionOfficeExtraction | permissionPDFExtraction

var textExtractionFamilyUnits = map[filetype.Family]Permission{
	filetype.Text:   permissionTextExtraction,
	filetype.Office: permissionOfficeExtraction,
	filetype.PDF:    permissionPDFExtraction,
}

// textExtractionFamily names the family that a key is or belongs to, or "" for a key that text
// extraction does not read.
func textExtractionFamily(key string) filetype.Family {
	if family := filetype.Family(key); textExtractionFamilyUnits[family] != 0 {
		return family
	}
	if !validMediaTypePattern(key) || strings.HasSuffix(key, "/*") {
		return ""
	}
	return filetype.FamilyOf(key)
}

// textExtractionUnit returns the unit of a key's family.
func textExtractionUnit(key string) Permission {
	return textExtractionFamilyUnits[textExtractionFamily(key)]
}

// set returns the mode that these settings alone give the files of a key: the key's own mode,
// or for a media type the mode of its family.
func (t TextExtraction) set(key string) (string, bool) {
	mode, ok := t[key]
	if !ok {
		if family := string(textExtractionFamily(key)); family != key {
			mode, ok = t[family]
		}
	}
	return mode, ok
}

// Mode returns the mode of a file, or TextExtractionOff where nothing sets one: the gateway
// changes no file unless a policy says so.
func (t TextExtraction) Mode(file filetype.Type) string {
	if mode, ok := t[file.MediaType]; ok {
		return mode
	}
	if mode, ok := t[string(file.Family)]; ok {
		return mode
	}
	return TextExtractionOff
}

// Extracts reports whether a file becomes prompt text wherever its deployment does not read it.
func (t TextExtraction) Extracts(file filetype.Type) bool {
	return file.Family != "" && t.Mode(file) != TextExtractionOff
}

func (t TextExtraction) units() Permission {
	var units Permission
	for key := range t {
		units |= textExtractionUnit(key)
	}
	return units
}

func (t TextExtraction) validate() error {
	if len(t) == 0 {
		return configError("plugins.textExtraction must set the mode of text, office, pdf or a media type")
	}
	for _, key := range slices.Sorted(maps.Keys(t)) {
		if textExtractionFamily(key) == "" {
			return configError("plugins.textExtraction has %q, which is not text, office, pdf or a media type that text extraction reads, such as text/csv", key)
		}
		if !slices.Contains(textExtractionModes, t[key]) {
			return configError("plugins.textExtraction.%s must be off, auto or always", key)
		}
	}
	return nil
}

type Redaction struct {
	digestOnce     sync.Once
	digest         [64]byte
	CustomPatterns []string            `json:"customPatterns,omitempty"`
	Presets        []string            `json:"presets"`
	Literals       []redaction.Literal `json:"literals,omitempty"`
	// Parts are the parts of the exchange that the redaction reads, in the order of
	// RedactionParts, and Action is what a match does. Both are empty for the defaults: the
	// whole request, and replacing the match.
	Parts  []string `json:"parts,omitempty"`
	Action string   `json:"action,omitempty"`
}

// RedactionParts names the parts that a redaction can read. "request" is every part of a
// request, and a redaction that names no part reads those.
var RedactionParts = []string{"request", "system", "user", "assistant", "toolResults", "tools", "response"}

var redactionRequestParts = map[string]redaction.Part{
	"system": redaction.PartSystem, "user": redaction.PartUser, "assistant": redaction.PartAssistant,
	"toolResults": redaction.PartToolResults, "tools": redaction.PartTools,
}

// RedactionActions names what a redaction does with a match. "replace" writes a placeholder,
// "restore" writes a numbered placeholder and puts the value back in the response, "refuse"
// fails the request, and "record" counts the match and leaves the text as it is.
var RedactionActions = map[string]redaction.Action{
	"replace": redaction.ActionReplace, "restore": redaction.ActionRestore, "refuse": redaction.ActionRefuse, "record": redaction.ActionRecord,
}

// redactionParts reads the parts that a redaction names. It refuses a part that is unknown or
// named twice, and a request part beside "request", which already holds it.
func redactionParts(names []string) (redaction.Parts, error) {
	if len(names) == 0 {
		return redaction.RequestParts, nil
	}
	var parts redaction.Parts
	for _, name := range names {
		named := redaction.PartsOf(redaction.PartResponse)
		if part, ok := redactionRequestParts[name]; ok {
			named = redaction.PartsOf(part)
		} else if name == "request" {
			named = redaction.RequestParts
		} else if name != "response" {
			return 0, configError("unknown redaction part %q", name)
		}
		if parts&named != 0 {
			return 0, configError("redaction part %q is named twice", name)
		}
		parts |= named
	}
	return parts, nil
}

// scope returns the parts and the action of the redaction as its matcher takes them.
func (r *Redaction) scope() (redaction.Parts, redaction.Action, error) {
	parts, err := redactionParts(r.Parts)
	if err != nil {
		return 0, 0, err
	}
	action, known := RedactionActions[r.Action]
	if r.Action == "" {
		action, known = redaction.ActionReplace, true
	}
	if !known {
		return 0, 0, configError("unknown redaction action %q", r.Action)
	}
	if action == redaction.ActionRestore && parts&redaction.PartsOf(redaction.PartResponse) != 0 {
		return 0, 0, configError("a redaction that restores values reads only request parts")
	}
	return parts, action, nil
}

// Changes reports whether the redaction has a detector that replaces, restores or refuses matches
// in one of parts. One that only records them changes nothing.
func (r *Redaction) Changes(parts redaction.Parts) bool {
	if r == nil || len(r.Presets) == 0 && len(r.CustomPatterns) == 0 && len(r.Literals) == 0 {
		return false
	}
	read, action, err := r.scope()
	return err == nil && read&parts != 0 && action != redaction.ActionRecord
}

// pluginUnits are the plugins that combine on their own: a required plugin
// setting replaces only the defaults of the same plugin.
const pluginUnits = permissionRedaction | textExtractionUnits | permissionExport | permissionPromptCaching | permissionClassification | permissionPadding | permissionScreening

func (p *Plugins) units() Permission {
	var units Permission
	if p != nil && p.Redaction != nil {
		units |= permissionRedaction
	}
	if p != nil {
		units |= p.TextExtraction.units()
	}
	if p != nil && p.Export != nil {
		units |= permissionExport
	}
	if p != nil && p.PromptCaching != "" {
		units |= permissionPromptCaching
	}
	if p != nil && p.Classification != nil {
		units |= permissionClassification
	}
	if p != nil && p.Padding != nil {
		units |= permissionPadding
	}
	if p != nil && p.Screening != nil {
		units |= permissionScreening
	}
	return units
}

// only returns the plugins among units, sharing their settings, or nil when
// none of them is set.
func (p *Plugins) only(units Permission) *Plugins {
	set := p.units()
	if set&units == 0 {
		return nil
	}
	if set&^units == 0 {
		return p
	}
	part := &Plugins{}
	if units&permissionRedaction != 0 {
		part.Redaction = p.Redaction
	}
	if units&set&textExtractionUnits != 0 {
		part.TextExtraction = TextExtraction{}
		for key, mode := range p.TextExtraction {
			if units&textExtractionUnit(key) != 0 {
				part.TextExtraction[key] = mode
			}
		}
	}
	if units&permissionExport != 0 {
		part.Export = p.Export
	}
	if units&permissionPromptCaching != 0 {
		part.PromptCaching = p.PromptCaching
	}
	if units&permissionClassification != 0 {
		part.Classification = p.Classification
	}
	if units&permissionPadding != 0 {
		part.Padding = p.Padding
	}
	if units&permissionScreening != 0 {
		part.Screening = p.Screening
	}
	return part
}

func (c *Config) validate() error {
	if c == nil || c.Schema != "stogas.key-config.compiled.v1" || c.CompilerVersion != CompilerVersion {
		return configError("unsupported schema or compiler version")
	}
	if c.Routing.Retries < 0 || c.Routing.Retries > MaxRetries {
		return configError("routing.retries must be an integer from 0 to 3")
	}
	if c.Routing.Fallbacks < 0 || c.Routing.Fallbacks > MaxFallbacks {
		return configError("routing.fallbacks must be an integer from 0 to 2")
	}
	if a := c.Routing.Affinity; a != "" && a != AffinityConversation && a != AffinityNone {
		return configError("routing.affinity must be conversation or none")
	}
	if o := c.Routing.FallbackOrder; o != "" && !validFallbackOrder(o) {
		return errFallbackOrder
	}
	if m := c.Routing.MissingEncryptionKeys; m != "" && !validMissingEncryptionKeys(m) {
		return configError("routing.missingEncryptionKeys must be skip or fail")
	}
	if c.Timeouts != nil {
		for _, field := range []struct {
			name  string
			value *int
		}{{"totalSeconds", c.Timeouts.TotalSeconds}, {"outputIdleSeconds", c.Timeouts.OutputIdleSeconds}} {
			if field.value != nil && (*field.value < 1 || *field.value > int(MaxRequestTimeout/time.Second)) {
				return configError("timeouts.%s must be an integer from 1 to 3600", field.name)
			}
		}
	}
	if err := c.Routing.validateLists(); err != nil {
		return err
	}
	if err := c.Routing.Query.validate(); err != nil {
		return err
	}

	if err := c.Access.validate(); err != nil {
		return err
	}
	if err := c.Input.validate(); err != nil {
		return err
	}
	if err := c.Plugins.validate(); err != nil {
		return err
	}
	return nil
}

func (a *Access) validate() error {
	if a == nil {
		return nil
	}
	if a.Schedule == nil && a.Networks == nil && a.Countries == nil && a.Transports == nil && a.KeyExchanges == nil && a.Authentication == nil && a.WorkloadIssuers == nil {
		return configError("access requires schedule, networks, countries, transports, keyExchanges, authentication or workloadIssuers")
	}
	if err := a.Networks.validate(); err != nil {
		return err
	}
	if err := a.Countries.validate("access.countries", "country", "an ISO 3166-1 alpha-2 country code or a region such as eu", countryEntry); err != nil {
		return err
	}
	if a.Countries != nil {
		// A region in deny can hold every country of an allow list that names
		// none of the same entries.
		a.Countries = &Lists{Allow: countriesOf(a.Countries.Allow), Deny: countriesOf(a.Countries.Deny)}
		if err := a.Countries.validate("access.countries", "country", "", countryCode); err != nil {
			return err
		}
	}
	if err := a.Transports.validate("access.transports", "connection mode", "https, attested_tls or e2ee", func(mode string) bool {
		return slices.Contains(transports, mode)
	}); err != nil {
		return err
	}
	if err := a.KeyExchanges.validate("access.keyExchanges", "key exchange", strings.Join(keyExchanges[:len(keyExchanges)-1], ", ")+" or "+keyExchanges[len(keyExchanges)-1], func(name string) bool {
		return slices.Contains(keyExchanges, name)
	}); err != nil {
		return err
	}
	if err := a.Authentication.validate("access.authentication", "method", "secret, workload or dashboard", func(method string) bool {
		return slices.Contains(authentications, method)
	}); err != nil {
		return err
	}
	if err := a.WorkloadIssuers.validate("access.workloadIssuers", "issuer", "an https URL without a query or fragment", workloadIssuer); err != nil {
		return err
	}
	return a.Schedule.validate()
}

func (s *Schedule) validate() error {
	if s == nil {
		return nil
	}
	// An empty deny list is the neutral value that replaces a default. An
	// empty allow list would refuse every request, which enabled already says.
	if s.Allow == nil && s.Deny == nil {
		return configError("access.schedule requires allow or deny")
	}
	if s.Allow != nil && len(s.Allow) == 0 {
		return configError("access.schedule.allow requires at least one period")
	}
	locations := make(map[string]*time.Location)
	for _, list := range [2]struct {
		name    string
		windows []Window
	}{{"allow", s.Allow}, {"deny", s.Deny}} {
		for index := range list.windows {
			if err := list.windows[index].validate(list.name, locations); err != nil {
				return err
			}
		}
	}
	s.allows = nil
	if s.Allow != nil {
		s.allows = [][]Window{s.Allow}
	}
	return nil
}

// schedule returns the schedule, if any.
func (a *Access) schedule() *Schedule {
	if a == nil {
		return nil
	}
	return a.Schedule
}

// periods counts the periods of the schedule.
func (s *Schedule) periods() int {
	if s == nil {
		return 0
	}
	count := len(s.Deny)
	for _, allow := range s.allows {
		count += len(allow)
	}
	return count
}

// refuses reports whether the schedule refuses a request at now: a deny
// period covers it, or an allow list has no period that does.
func (s *Schedule) refuses(now time.Time) bool {
	if s == nil {
		return false
	}
	covers := func(window Window) bool { return window.covers(now) }
	if slices.ContainsFunc(s.Deny, covers) {
		return true
	}
	for _, allow := range s.allows {
		if !slices.ContainsFunc(allow, covers) {
			return true
		}
	}
	return false
}

// Effective returns the schedule as the effective policy shows it.
func (s *Schedule) Effective() *EffectiveSchedule {
	if s == nil {
		return nil
	}
	return &EffectiveSchedule{Allow: s.allows, Deny: s.Deny}
}

func (w *Window) validate(list string, locations map[string]*time.Location) error {
	if w == nil || len(w.Days) == 0 || len(w.Days) > 7 {
		return configError("access.schedule.%s period days are invalid", list)
	}
	start, ok := clockMinute(w.Start)
	if !ok {
		return configError("access.schedule.%s period start is invalid", list)
	}
	end, ok := clockEndMinute(w.End)
	if !ok || start >= end {
		return configError("access.schedule.%s period end is invalid", list)
	}
	if len(w.TimeZone) > 64 || !timeZonePattern.MatchString(w.TimeZone) {
		return configError("access.schedule.%s period time zone is invalid", list)
	}
	location := locations[w.TimeZone]
	if location == nil {
		var err error
		location, err = time.LoadLocation(w.TimeZone)
		if err != nil {
			return configError("access.schedule.%s period time zone is invalid", list)
		}
		locations[w.TimeZone] = location
	}
	weekdays := make(map[time.Weekday]bool, len(w.Days))
	for _, day := range w.Days {
		weekday, ok := policyWeekday(day)
		if !ok || weekdays[weekday] {
			return configError("access.schedule.%s period days are invalid", list)
		}
		weekdays[weekday] = true
	}
	w.startMinute = start
	w.endMinute = end
	w.location = location
	w.weekdays = weekdays
	return nil
}

func (p *Plugins) validate() error {
	if p != nil {
		if err := p.Export.Validate(); err != nil {
			return configError("invalid export configuration")
		}
		if err := p.Screening.Validate(); err != nil {
			return configError("invalid screening configuration")
		}
		if p.TextExtraction != nil {
			if err := p.TextExtraction.validate(); err != nil {
				return err
			}
		}
		if p.PromptCaching != "" {
			if err := validatePromptCaching(p.PromptCaching); err != nil {
				return err
			}
		}
		if err := validateClassification(p.Classification); err != nil {
			return err
		}
		if err := p.Padding.validate(); err != nil {
			return err
		}
	}
	if p == nil || p.Redaction == nil {
		if p == nil {
			return nil
		}
		if p.units() != 0 {
			return nil
		}
		return configError("plugins require explicit configuration")
	}
	selected := p.Redaction
	if err := redaction.ValidateLiterals(selected.Literals); err != nil {
		return configError("invalid redaction literals")
	}
	if selected.Presets == nil {
		return configError("redaction presets are missing")
	}
	seen := map[string]bool{}
	for _, pattern := range selected.Presets {
		if !redactionPresets[pattern] || seen[pattern] {
			return configError("redaction preset is invalid")
		}
		seen[pattern] = true
	}
	seen = map[string]bool{}
	for _, pattern := range selected.CustomPatterns {
		if pattern == "" || len(pattern) > MaxCustomPatternBytes || seen[pattern] {
			return configError("custom redaction pattern is invalid")
		}
		seen[pattern] = true
	}
	if _, _, err := selected.scope(); err != nil {
		return err
	}
	if (len(selected.Parts) > 0 || selected.Action != "") && len(selected.Presets) == 0 && len(selected.CustomPatterns) == 0 && len(selected.Literals) == 0 {
		return configError("redaction parts and action need a preset, a custom pattern or literals")
	}
	return nil
}

// DeniedAt reports whether the schedules of the policies refuse a request at
// now.
func (c *Config) DeniedAt(now time.Time) bool {
	return c != nil && c.Access.schedule().refuses(now)
}

func (w *Window) covers(now time.Time) bool {
	local := now.In(w.location)
	minute := local.Hour()*60 + local.Minute()
	return w.weekdays[local.Weekday()] && minute >= w.startMinute && minute < w.endMinute
}

type Value struct {
	Type    string
	Boolean bool
	Integer *big.Int
	Decimal *Decimal
	String  string
	Strings []string
}

type Values interface {
	PolicyValue(path string) (Value, bool)
	// PolicyTokenPrice returns the price per million tokens of a token meter
	// for a request whose prompt has promptTokens tokens.
	PolicyTokenPrice(meter string, promptTokens int64) (Value, bool)
	PolicyContext() *Context
}

func compareValues(left, right Value) int {
	if left.Type != right.Type {
		return 0
	}
	switch left.Type {
	case "boolean":
		return boolCompare(left.Boolean, right.Boolean)
	case "decimal":
		if left.Decimal == nil || right.Decimal == nil {
			return 0
		}
		return left.Decimal.Cmp(right.Decimal)
	case "integer":
		if left.Integer == nil || right.Integer == nil {
			return 0
		}
		return left.Integer.Cmp(right.Integer)
	case "string":
		return strings.Compare(left.String, right.String)
	default:
		return 0
	}
}

func boolCompare(left, right bool) int {
	if left == right {
		return 0
	}
	if !left {
		return -1
	}
	return 1
}

func clockMinute(value string) (int, bool) {
	parsed, err := time.Parse("15:04", value)
	if err != nil || parsed.Format("15:04") != value {
		return 0, false
	}
	return parsed.Hour()*60 + parsed.Minute(), true
}

func clockEndMinute(value string) (int, bool) {
	if value == "24:00" {
		return 24 * 60, true
	}
	return clockMinute(value)
}

func policyWeekday(value string) (time.Weekday, bool) {
	switch value {
	case "sun":
		return time.Sunday, true
	case "mon":
		return time.Monday, true
	case "tue":
		return time.Tuesday, true
	case "wed":
		return time.Wednesday, true
	case "thu":
		return time.Thursday, true
	case "fri":
		return time.Friday, true
	case "sat":
		return time.Saturday, true
	default:
		return 0, false
	}
}

func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func configError(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, arguments...))
}

var exactFieldTypes = map[string]string{
	"deployment.promptCacheMinimumTokens":         "integer",
	"deployment.reasoningDefault":                 "string",
	"model.openWeights":                           "boolean",
	"model.refusalsRemoved":                       "boolean",
	"deployment.inputLimits.requestBytes":         "integer",
	"deployment.inputLimits.urlBytes":             "integer",
	"deployment.inputLimits.images.bytes":         "integer",
	"deployment.inputLimits.images.count":         "integer",
	"deployment.inputLimits.images.pixels":        "integer",
	"deployment.inputLimits.images.totalBytes":    "integer",
	"deployment.inputLimits.documents.bytes":      "integer",
	"deployment.inputLimits.documents.count":      "integer",
	"deployment.inputLimits.documents.pages":      "integer",
	"deployment.inputLimits.documents.totalBytes": "integer",
	"deployment.inputLimits.audio.bytes":          "integer",
	"deployment.inputLimits.audio.count":          "integer",
	"deployment.inputLimits.audio.seconds":        "integer",
	"deployment.inputLimits.audio.totalBytes":     "integer",
	"deployment.inputLimits.video.bytes":          "integer",
	"deployment.inputLimits.video.count":          "integer",
	"deployment.inputLimits.video.seconds":        "integer",
	"deployment.inputLimits.video.totalBytes":     "integer",
	"deployment.sampling.frequencyPenalty":        "boolean",
	"deployment.sampling.logitBias":               "boolean",
	"deployment.sampling.presencePenalty":         "boolean",
	"deployment.sampling.repetitionPenalty":       "boolean",
	"deployment.sampling.seed":                    "boolean",
	"deployment.sampling.temperature":             "boolean",
	"deployment.sampling.topK":                    "boolean",
	"deployment.sampling.topP":                    "boolean",
	"author.companyId":                            "string", "author.headquarteredCountry": "string", "author.name": "string", "author.id": "string",
	"deployment.approvalRequired": "boolean", "deployment.contextWindowTokens": "integer", "deployment.maxInputTokens": "integer",
	"deployment.dataHandling.endToEndEncrypted": "boolean", "deployment.dataHandling.processingLocation": "string",
	"deployment.dataHandling.processingWithin": "string_list", "deployment.dataHandling.retentionDays": "integer",
	"deployment.dataHandling.storageLocation": "string", "deployment.dataHandling.storageWithin": "string_list",
	"deployment.dataHandling.tee": "boolean", "deployment.dataHandling.teeVerified": "boolean",
	"deployment.dataHandling.trainingUse": "boolean", "deployment.dataHandling.zeroDataRetention": "boolean",
	"deployment.dataHandling.isolatedPromptCache": "boolean", "deployment.dataHandling.certifications": "string_list",
	"deployment.documentFormats.extensions": "string_list", "deployment.documentFormats.mediaTypes": "string_list",
	"deployment.hosting": "string", "deployment.companies": "string_list", "deployment.dataHandling.sharedWith": "string_list",
	"deployment.inputModalities": "string_list", "deployment.maxOutputTokens": "integer",
	"deployment.modelId": "string", "deployment.outputModalities": "string_list",
	"deployment.reasoning": "string", "deployment.reasoningEfforts": "string_list",
	"deployment.reasoningMaxTokens.maximum": "integer", "deployment.reasoningMaxTokens.minimum": "integer",
	"deployment.retirementDate": "string", "deployment.upstream.chuteId": "string",
	"deployment.upstream.deploymentType": "string", "deployment.upstream.gpuCount": "integer",
	"deployment.upstream.inferenceGeo": "string",
	"deployment.upstream.model":        "string", "deployment.upstream.modelFormat": "string",
	"deployment.upstream.modelVersion": "string", "deployment.upstream.reasoningMode": "string",
	"deployment.upstream.serviceTier": "string", "deployment.weightPrecision": "string",
	"credential.accountOptions": "string_list",
	"credential.kind":           "string", "deployment.id": "string", "model.authorId": "string", "model.groupIds": "string_list",
	"model.maxOutputTokens": "integer", "model.name": "string", "model.reasoning": "string",
	"model.reasoningEfforts": "string_list", "model.reasoningMaxTokens.maximum": "integer",
	"model.reasoningMaxTokens.minimum": "integer", "model.releaseDate": "string", "model.id": "string",
	"provider.companyId": "string", "provider.headquarteredCountry": "string",
	"provider.name": "string", "provider.id": "string",
	"request.authentication": "string", "request.bodyBytes": "integer", "request.clientCountry": "string",
	"request.clientTools": "string_list", "request.clientWithin": "string_list", "request.estimatedTextTokens": "integer",
	"request.hostedTools": "string_list",
	"request.interface":   "string", "request.keyExchange": "string",
	"request.mcpServers": "string_list", "request.mcpServersWithoutApproval": "string_list",
	"request.mcpTools": "string_list",
	"request.model":    "string_list", "request.store": "boolean", "request.storedInput": "boolean",
	"request.systemMessages": "boolean", "request.time": "timestamp", "request.transport": "string",
	"route.acceptedInterfaces": "string_list", "route.interface": "string", "route.postQuantumTls": "boolean",
	"route.providerId": "string", "route.id": "string",
}

func init() {
	// deployment.inferenceDataHandling holds the model call's own data handling, in the fields of
	// the joined view.
	for path, fieldType := range maps.Clone(exactFieldTypes) {
		if field, ok := strings.CutPrefix(path, "deployment.dataHandling."); ok {
			exactFieldTypes["deployment.inferenceDataHandling."+field] = fieldType
		}
	}
	for _, capability := range []string{
		"customTools", "explicitPromptCaching", "functionCalling", "implicitPromptCaching",
		"parallelFunctionCalling", "streaming", "structuredOutputs", "systemMessages",
		"toolChoice", "toolChoiceNone", "toolResultDocuments", "toolResultImages",
	} {
		exactFieldTypes["deployment.capabilities."+capability] = "boolean"
	}
	// Long prompt prices vary by deployment; blendedPrice reads them for a
	// stated prompt size.
	for _, meter := range []string{
		"cache_write_12h_input_tokens", "cache_write_1h_input_tokens", "cache_write_5m_input_tokens",
		"cache_write_input_tokens", "cached_input_tokens", "input_tokens", "output_tokens", "reasoning_tokens",
	} {
		exactFieldTypes["deployment.pricing."+meter+".per_mill_tokens"] = "decimal"
	}
}

func FieldType(path string) (string, bool) {
	fieldType, ok := exactFieldTypes[path]
	return fieldType, ok
}

func FieldPaths() []string {
	paths := make([]string, 0, len(exactFieldTypes))
	for path := range exactFieldTypes {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func stringSet(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

// RedactionDigest identifies the matcher that the redaction settings compile
// to, hashing them once across requests. A matcher depends on them alone, so
// plugin sections that differ only in export or text extraction share one.
func (p *Plugins) RedactionDigest() [64]byte {
	if p == nil || p.Redaction == nil {
		return sha512.Sum512(nil)
	}
	r := p.Redaction
	r.digestOnce.Do(func() {
		raw, _ := json.Marshal(struct {
			Version   int
			Redaction *Redaction
		}{CompilerVersion, r})
		r.digest = sha512.Sum512(raw)
	})
	return r.digest
}

func (c *Config) Activated() bool { return c != nil && c.activated }
