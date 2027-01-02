package policy

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

const MaxSourceBytes = 256 << 10
const MaxStoredSourceBytes = (MaxSourceBytes*4+2)/3 + 512

var policyName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// validPolicyName reports whether a rule or a limit can have a name. Every JavaScript object
// inherits a constructor property, so a reader that looks one up by name in a plain object would
// find a function for it.
// checkPolicyName refuses what cannot name a rule or a limit.
func checkPolicyName(name string) error {
	switch {
	case name == "constructor":
		return configError(`Use another name than "constructor"`)
	case !policyName.MatchString(name):
		return configError(`Use up to 48 lowercase letters, digits, "_" and "-", and start with a letter`)
	}
	return nil
}

// Source is immutable. Control owns the amounts of limits and editing permissions; Config
// contains the instructions the gateway enforces. A shared source never gains
// defaults that depend on its organization/folder/key position.
type Source struct {
	Rules           []Rule
	Limits          []Limit
	settings        Permission
	defaultSettings bool
	// yielded are the settings of an activated default rule that a nearer policy's default
	// replaces.
	yielded         Permission
	defaultOrdering *ordering
	// defaultAffinity is the routing.affinity of the policy's default rule, and defaultMetadata the
	// metadata.
	defaultAffinity   *affinityRule
	defaultMetadata   *metadataRule
	encryptedSections *SourceDocument
	// RequiredEncryptionKeyIDs names the roots of the sections that opening
	// this source decrypted.
	RequiredEncryptionKeyIDs []string
	Config                   *Config
	Digest                   string
	Delegation               Delegation
	// targets is set when a rule or a limit lists resources that it covers or that skip it.
	targets bool
	// each lists what the policy's limits count each of.
	each []Scope
	// work is what the policy's expressions and rules charge their cost to.
	work *policyWork
}

// ordering is a policy's routing.sort. Every ordering applies: each criterion
// orders the ties of the ones before it.
type ordering struct {
	sorts []Sort
	// rule names the default rule that set this ordering.
	rule string
}

// affinityRule is a default rule's routing.affinity, which composition places as it places
// a default ordering.
type affinityRule struct {
	value, rule string
}

// takeOrdering moves a default rule's ordering to its policy, so composition
// places it without activating rules.
func (s *Source) takeOrdering(rule string) *ordering {
	routing := &s.Config.Routing
	taken := &ordering{rule: rule}
	if query := routing.Query; query != nil {
		taken.sorts, query.OrderBy = query.OrderBy, nil
		if len(query.Filters) == 0 {
			routing.Query = nil
		}
	}
	s.settings &^= permissionSort
	return taken
}

// takeAffinity moves a default rule's routing.affinity to its policy, as takeOrdering moves its
// ordering.
func (s *Source) takeAffinity(rule string) *affinityRule {
	taken := &affinityRule{value: s.Config.Routing.Affinity, rule: rule}
	s.Config.Routing.Affinity = ""
	s.settings &^= permissionAffinity
	return taken
}

// SourceDocument retains the checked canonical bytes until compilation. Its
// immutable identity lets callers find an existing source before compiling it.
type SourceDocument struct {
	canonical []byte
	digest    string
	// encrypted holds, in name order, the sections that hold values under a
	// customer key; readableProcessing is an object of the other processing sections.
	encrypted          []encryptedSection
	readableProcessing json.RawMessage
	// openedDelta is how much longer the encrypted sections are once decrypted.
	openedDelta  int
	fields       map[string]json.RawMessage
	rules        map[string]ruleDocument
	usedSections Permission
}

type sourceBody struct {
	Schema   string          `json:"$schema"`
	Access   *Access         `json:"access"`
	Input    *Input          `json:"input"`
	Output   *Output         `json:"output"`
	Limits   json.RawMessage `json:"limits"`
	Metadata Metadata        `json:"metadata"`
	Timeouts *Timeouts       `json:"timeouts"`
	Routing  *struct {
		Nodes     *NodeLists `json:"nodes"`
		Filter    string     `json:"filter"`
		Sort      []Sort     `json:"sort"`
		Affinity  string     `json:"affinity"`
		Retries   *int       `json:"retries"`
		Fallbacks *int       `json:"fallbacks"`
		// FallbackAfterSeconds limits the start of a stream while a fallback is left.
		FallbackAfterSeconds *int `json:"fallbackAfterSeconds"`
		// FallbackOrder is which pair a fallback calls: see the FallbackOrder constants.
		FallbackOrder string `json:"fallbackOrder"`
		// MissingEncryptionKeys is skip or refuse: see the MissingEncryptionKeys constants.
		MissingEncryptionKeys string          `json:"missingEncryptionKeys"`
		DropParameters        *DropParameters `json:"dropParameters"`
	} `json:"routing"`
	processingBody
	Rules      json.RawMessage `json:"rules"`
	Delegation Delegation      `json:"delegation"`
}

// processingBody holds the sections that process the content of a request and its reply. They
// compile apart from the others, because a customer key can encrypt them and because the sources of
// a chain often repeat them.
type processingBody struct {
	TextExtraction TextExtraction          `json:"textExtraction"`
	Redaction      *redactionconfig.Source `json:"redaction"`
	Classification []Classifier            `json:"classification"`
	Screening      *screeningconfig.Config `json:"screening"`
	Instructions   *Instructions           `json:"instructions"`
	PromptCaching  string                  `json:"promptCaching"`
	Padding        string                  `json:"padding"`
	Pacing         *struct {
		IntervalMilliseconds *int `json:"intervalMilliseconds"`
	} `json:"pacing"`
	Export *exportconfig.Config `json:"export"`
}

var (
	policySections     = setting.Names(reflect.TypeFor[sourceBody]())
	processingSections = setting.Names(reflect.TypeFor[processingBody]())
	// settingSections are the sections that hold settings alone, of which each sets at least one.
	settingSections = []struct {
		name     string
		settings []string
	}{
		{"access", setting.Names(reflect.TypeFor[Access]())},
		{"input", setting.Names(reflect.TypeFor[Input]())},
		{"output", setting.Names(reflect.TypeFor[Output]())},
		{"timeouts", setting.Names(reflect.TypeFor[Timeouts]())},
		{"routing", setting.Names(reflect.TypeOf(sourceBody{}.Routing).Elem())},
	}
	// ruleSections are the sections that a rule can hold: every one but those that say something about
	// the whole policy, and the limits, which take conditions of their own.
	ruleSections = slices.DeleteFunc(slices.Clone(policySections), func(section string) bool {
		return section == "$schema" || section == "limits" || section == "rules" || section == "delegation"
	})
)

func (d *SourceDocument) Digest() string        { return d.digest }
func (d *SourceDocument) CanonicalJSON() []byte { return bytes.Clone(d.canonical) }

// ParseSourceDocument bounds input before canonicalizing. PostgreSQL jsonb
// includes insignificant whitespace; the canonical document has the content cap.
func ParseSourceDocument(raw []byte) (*SourceDocument, error) {
	return parseSourceDocument(raw, nil)
}

func parseSourceDocument(raw []byte, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	if len(raw) > 2*MaxStoredSourceBytes {
		return nil, errSourceSize
	}
	if err := checkValues(raw); err != nil {
		return nil, err
	}
	canonical := jsontext.Value(bytes.Clone(raw))
	if err := canonical.Canonicalize(); err != nil {
		return nil, errNoJSON
	}
	if len(canonical)+1 > MaxStoredSourceBytes {
		return nil, errSourceSize
	}
	var doc map[string]json.RawMessage
	if err := jsonv2.Unmarshal(canonical, &doc); err != nil {
		return nil, configError("Use an object")
	}
	return sourceDocument(append(canonical, '\n'), doc, envelopes)
}

var (
	errNoJSON     = configError("This is not valid JSON")
	errSourceSize = configError("A policy holds at most %s bytes", setting.Number(MaxSourceBytes))
)

// checkValues refuses what JSON can hold and no setting takes: null, which could turn an explicit
// requirement off unnoticed, an empty text, which reads as a setting that the policy leaves out, so
// that a secret that a deployment forgot to fill in would turn its protection off, and a number
// outside of IEEE 754, which canonicalization would change. Only a header can have an empty value.
func checkValues(raw []byte) error {
	decoder := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			return nil
		}
		if failure, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
			if errors.Is(failure, jsontext.ErrDuplicateName) {
				return setting.At(setting.Path(failure.JSONPointer), "This name is already used here")
			}
			return setting.At(setting.Path(failure.JSONPointer), "This is not valid JSON: %v", failure.Err)
		}
		if err != nil {
			return errNoJSON
		}
		missing := token.Kind() == 'n'
		if token.Kind() == '"' && token.String() == "" {
			// Of the names and values that an object has read, every second one is a value.
			container, read := decoder.StackIndex(decoder.StackDepth())
			missing = container != '{' || read%2 == 0 && decoder.StackPointer().Parent().LastToken() != "headers"
		}
		if missing {
			return setting.At(setting.Path(decoder.StackPointer()), "This is empty. Write a value, or remove it")
		}
		if token.Kind() == '0' {
			if _, err := token.Float(); err != nil {
				return setting.At(setting.Path(decoder.StackPointer()), "Use a smaller number")
			}
		}
	}
}

// Fields come from the canonical document. Reuse them for rule fragments and
// readable compilation instead of decoding the ciphertext at every layer.
func sourceDocument(canonical []byte, fields map[string]json.RawMessage, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !slices.Contains(policySections, name) {
			return nil, setting.Unknown(name, policySections)
		}
	}
	document := &SourceDocument{fields: fields, canonical: canonical}
	if err := document.parseProcessing(envelopes); err != nil {
		return nil, err
	}
	// The budget counts what an encrypted value holds instead of its ciphertext. Rules share the
	// budget of their policy.
	contentBytes := len(canonical) + document.openedDelta
	var err error
	document.rules, err = parseRuleDocuments(fields["rules"], envelopes)
	if err != nil {
		return nil, err
	}
	for _, rule := range document.rules {
		contentBytes += rule.source.openedDelta
	}
	if contentBytes > MaxSourceBytes {
		return nil, errSourceSize
	}
	// Logs, receipts and Control's policy_version.sha512 name this digest, so like
	// every RFC 8785 identity it excludes the document file's trailing newline.
	// Customers write this content, so its hash resists collisions at ML-DSA-87's level.
	sum := sha512.Sum512(bytes.TrimSuffix(canonical, []byte{'\n'}))
	document.digest = hex.EncodeToString(sum[:])
	document.usedSections = document.sections()
	return document, nil
}

// canonicalObject joins canonical members into a canonical JSON object.
func canonicalObject(fields map[string]json.RawMessage) json.RawMessage {
	return bytes.TrimSuffix(canonicalSourceFields(fields), []byte{'\n'})
}

// All field names are the ASCII source-schema names and all values are already
// canonical JSON. Selecting a subset preserves JCS without rescanning values.
func canonicalSourceFields(fields map[string]json.RawMessage) []byte {
	names := make([]string, 0, len(fields))
	size := 3
	for name, value := range fields {
		names = append(names, name)
		size += len(name) + len(value) + 4
	}
	sort.Strings(names)
	raw := make([]byte, 0, size)
	raw = append(raw, '{')
	for i, name := range names {
		if i > 0 {
			raw = append(raw, ',')
		}
		raw = append(raw, '"')
		raw = append(raw, name...)
		raw = append(raw, '"', ':')
		raw = append(raw, fields[name]...)
	}
	return append(raw, '}', '\n')
}

// CompileSource prepares a saved policy as RoutingSource does. Financial fields
// remain opaque here because PostgreSQL enforces every applicable live counter.
func CompileSource(raw []byte) (*Source, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	return document.RoutingSource()
}

// RoutingSource prepares readable settings without opening ciphertext.
// Activate retains the applicable envelopes for selected-only transformation.
func (d *SourceDocument) RoutingSource() (*Source, error) {
	source, err := d.compile(nil, &celCompiler{prepare: true})
	if err == nil && d.Encrypted() {
		source.encryptedSections = d
	}
	return source, err
}

// compile prepares a policy with its rules and limits.
func (d *SourceDocument) compile(processing map[[64]byte]*Processing, compiler *celCompiler) (*Source, error) {
	source, err := d.compileSettings(processing, compiler)
	if err != nil {
		return nil, err
	}
	source.Limits, source.each, err = compileLimits(d.fields["limits"], compiler)
	if err != nil {
		return nil, err
	}
	for _, limit := range source.Limits {
		source.targets = source.targets || limit.listed()
	}
	source.Rules, err = compileRules(d.rules, processing, compiler)
	if err != nil {
		return nil, err
	}
	var ordered Permission
	for _, rule := range source.Rules {
		source.targets = source.targets || rule.listed()
		// Rules have no order and a request can match several, so one rule at most sets each of what
		// decides the order of candidates, and the default metadata.
		orders := rule.Value.settings & (permissionSort | permissionAffinity | permissionFallbackOrder | permissionMetadata)
		if again := orders & ordered; again != 0 {
			name := again.sectionNames()[0]
			return nil, setting.At("rules."+rule.Name+"."+name, "Only one rule can set %s", name)
		}
		ordered |= orders
		if orders&permissionAffinity != 0 {
			source.defaultAffinity = rule.Value.takeAffinity(rule.Name)
		}
		if orders&permissionSort != 0 {
			source.defaultOrdering = rule.Value.takeOrdering(rule.Name)
		}
		if orders&permissionMetadata != 0 {
			source.defaultMetadata = rule.Value.takeMetadata(rule.Name)
		}
	}
	if err := source.checkMetadata(); err != nil {
		return nil, err
	}
	if compiler.prepare {
		// A stored policy that only a combined view shows passed these checks
		// when it was saved.
		if err := source.checkSections(); err != nil {
			return nil, err
		}
	}
	return source, nil
}

// compileSettings compiles the readable settings that a policy or a rule states itself. Encrypted sections stay
// in the document and are opened only when the caller has the required customer key.
func (d *SourceDocument) compileSettings(processing map[[64]byte]*Processing, compiler *celCompiler) (*Source, error) {
	var err error
	fields := make(map[string]json.RawMessage, len(d.fields))
	for name, value := range d.fields {
		if name != "rules" && !slices.Contains(processingSections, name) {
			fields[name] = value
		}
	}
	var doc sourceBody
	if err := setting.Decode(canonicalSourceFields(fields), &doc); err != nil {
		return nil, err
	}
	if err := setting.Choice("$schema", doc.Schema, "https://stogas.ai/schemas/policy-v1.json"); err != nil {
		return nil, err
	}
	// A section that sets nothing is a mistake, which nothing else would show. Some decode alike whether they
	// set nothing or a neutral value, so their text tells which.
	for _, section := range settingSections {
		if string(fields[section.name]) == "{}" {
			return nil, setting.Within(section.name, setting.AddOne(section.settings))
		}
	}
	config := &Config{Access: doc.Access, Input: doc.Input, Output: doc.Output, Metadata: doc.Metadata, Timeouts: doc.Timeouts, Routing: Routing{Fallbacks: DefaultFallbacks}}
	source := &Source{Config: config, Digest: d.digest, Delegation: doc.Delegation, work: compiler.work()}
	source.settings = settingsMask(d.ownSections())

	if set := doc.Routing; set != nil {
		if set.Filter != "" || len(set.Sort) > 0 {
			if config.Routing.Query, err = compileRouting(set.Filter, set.Sort, compiler); err != nil {
				return nil, setting.Within("routing", err)
			}
		}
		if set.Nodes != nil {
			config.Routing.Nodes = []*NodeLists{set.Nodes}
		}
		if set.Retries != nil {
			config.Routing.Retries = *set.Retries
		}
		if set.Fallbacks != nil {
			config.Routing.Fallbacks = *set.Fallbacks
		}
		config.Routing.FallbackAfterSeconds = set.FallbackAfterSeconds
		config.Routing.Affinity, config.Routing.FallbackOrder = set.Affinity, set.FallbackOrder
		config.Routing.MissingEncryptionKeys, config.Routing.DropParameters = set.MissingEncryptionKeys, set.DropParameters
	}

	if err := config.validate(); err != nil {
		return nil, err
	}
	if raw := d.readableProcessing; len(raw) > 0 {
		identity := sha512.Sum512(raw)
		config.Processing = processing[identity]
		if config.Processing == nil {
			config.Processing, err = compileProcessing(raw)
			if err != nil {
				return nil, err
			}
			if processing != nil {
				processing[identity] = config.Processing
			}
		}
	}
	return source, nil
}

// compileProcessing compiles an object of processing sections, which holds at least one.
func compileProcessing(raw []byte) (*Processing, error) {
	var doc processingBody
	if err := setting.Decode(raw, &doc); err != nil {
		return nil, err
	}
	result := &Processing{Classification: doc.Classification, TextExtraction: doc.TextExtraction, Export: doc.Export, PromptCaching: doc.PromptCaching, Padding: doc.Padding, Screening: doc.Screening, Instructions: doc.Instructions}
	// An empty pacing paces nothing, as an empty redaction redacts nothing, and replaces defaults.
	if set := doc.Pacing; set != nil {
		result.Pacing = &Pacing{}
		if interval := set.IntervalMilliseconds; interval != nil {
			if err := setting.Range("pacing.intervalMilliseconds", interval, minPacingIntervalMilliseconds, maxPacingIntervalMilliseconds); err != nil {
				return nil, err
			}
			result.Pacing.IntervalMilliseconds = *interval
		}
	}
	if doc.Redaction != nil {
		var err error
		if result.Redaction, err = doc.Redaction.Config(); err != nil {
			return nil, setting.Within("redaction", err)
		}
	}
	return result, result.validate()
}
