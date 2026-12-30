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
	"sort"
	"strconv"
	"strings"
	"sync"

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
func validPolicyName(name string) bool {
	return policyName.MatchString(name) && name != "constructor"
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
	// defaultAffinity is the routing.affinity of the policy's default rule.
	defaultAffinity   *affinityRule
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
	Schema     *string         `json:"$schema"`
	Rules      json.RawMessage `json:"rules"`
	Limits     json.RawMessage `json:"limits"`
	Delegation Delegation      `json:"delegation"`
	Access     *Access         `json:"access"`
	Input      *Input          `json:"input"`
	Output     *Output         `json:"output"`
	Timeouts   *Timeouts       `json:"timeouts"`
	Routing    *struct {
		Nodes     *NodeLists `json:"nodes"`
		Filter    *string    `json:"filter"`
		Sort      []Sort     `json:"sort"`
		Affinity  *string    `json:"affinity"`
		Retries   *int       `json:"retries"`
		Fallbacks *int       `json:"fallbacks"`
		// FallbackOrder is which pair a fallback calls: see the FallbackOrder constants.
		FallbackOrder *string `json:"fallbackOrder"`
		// MissingEncryptionKeys is skip or refuse: see the MissingEncryptionKeys constants.
		MissingEncryptionKeys *string         `json:"missingEncryptionKeys"`
		DropParameters        *DropParameters `json:"dropParameters"`
	} `json:"routing"`
	processingBody
}

// processingBody holds the sections that process the content of a request and its reply. They
// compile apart from the others, because a customer key can encrypt them and because the sources of
// a chain often repeat them.
type processingBody struct {
	Classification []string             `json:"classification"`
	Export         *exportconfig.Config `json:"export"`
	Instructions   *Instructions        `json:"instructions"`
	Pacing         *struct {
		IntervalMilliseconds *int `json:"intervalMilliseconds"`
	} `json:"pacing"`
	PromptCaching  *string                 `json:"promptCaching"`
	Redaction      *redactionconfig.Source `json:"redaction"`
	Screening      *screeningconfig.Config `json:"screening"`
	TextExtraction TextExtraction          `json:"textExtraction"`
}

var (
	sourceFields     = sourceJSONFields(reflect.TypeFor[sourceBody]())
	processingFields = sourceJSONFields(reflect.TypeFor[processingBody]())
)

// inRules reports whether a rule can hold a section: every one but those that say something about
// the whole policy, and the limits, which take conditions of their own.
func inRules(section string) bool {
	switch section {
	case "$schema", "limits", "rules", "delegation":
		return false
	}
	return sourceFields[section] != nil
}

func (d *SourceDocument) Digest() string        { return d.digest }
func (d *SourceDocument) CanonicalJSON() []byte { return bytes.Clone(d.canonical) }

// ParseSourceDocument bounds input before canonicalizing. PostgreSQL jsonb
// includes insignificant whitespace; the canonical document has the content cap.
func ParseSourceDocument(raw []byte) (*SourceDocument, error) {
	return parseSourceDocument(raw, nil)
}

func parseSourceDocument(raw []byte, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	if len(raw) == 0 || len(raw) > 2*MaxStoredSourceBytes {
		return nil, configError("source configuration size is invalid")
	}
	// jsontext canonicalization saturates overflowing numbers. JCS identities
	// must instead reject values outside finite IEEE 754, before normalization.
	decoder := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, configError("invalid source configuration JSON")
		}
		if token.Kind() == '0' {
			if _, err := token.Float(); err != nil {
				return nil, configError("source numbers must be finite IEEE 754 values")
			}
		}
	}
	canonical := jsontext.Value(bytes.Clone(raw))
	if err := canonical.Canonicalize(); err != nil || len(canonical)+1 > MaxStoredSourceBytes {
		return nil, configError("invalid source configuration JSON or size")
	}
	var doc map[string]json.RawMessage
	if err := jsonv2.Unmarshal(canonical, &doc); err != nil {
		return nil, configError("invalid source configuration")
	}
	return sourceDocument(append(canonical, '\n'), doc, envelopes)
}

// Fields come from the canonical document. Reuse them for rule fragments and
// readable compilation instead of decoding the ciphertext at every layer.
func sourceDocument(canonical []byte, fields map[string]json.RawMessage, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	if fields == nil {
		return nil, configError("source configuration requires an object")
	}
	for name := range fields {
		if sourceFields[name] == nil {
			return nil, configError("unknown policy field %q", name)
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
		return nil, configError("source configuration exceeds size limit")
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

// CompileSource prepares a saved, normalized source document. Financial fields
// remain opaque here because PostgreSQL enforces every applicable live counter.
func CompileSource(raw []byte) (*Source, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	if document.Encrypted() {
		return nil, configError("encrypted values require the matching customer key")
	}
	return document.compile(nil, &celCompiler{prepare: true})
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

// Compile readable settings. Encrypted sections stay in the document
// and are opened only when the caller has the required customer key.
func (d *SourceDocument) compile(processing map[[64]byte]*Processing, compiler *celCompiler) (*Source, error) {
	var err error
	fields := make(map[string]json.RawMessage, len(d.fields))
	for name, value := range d.fields {
		if name != "rules" && processingFields[name] == nil {
			fields[name] = value
		}
	}
	canonical := canonicalSourceFields(fields)
	var doc sourceBody
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		if invalid := invalidConfig(""); errors.As(err, &invalid) {
			return nil, invalid
		}
		return nil, configError("invalid source configuration: %v", err)
	}
	if doc.Schema != nil && *doc.Schema != "https://stogas.ai/schemas/policy-v1.json" {
		return nil, configError("unsupported source schema")
	}
	// Null cannot silently turn an explicitly supplied requirement off.
	if err := validateSourceMembers(canonical, "", reflect.TypeOf(doc)); err != nil {
		return nil, err
	}
	// These two decode alike whether they set nothing or a neutral value, so their text tells which.
	switch {
	case string(fields["input"]) == "{}":
		return nil, configError("input requires asciiOnly or mediaTypes")
	case string(fields["routing"]) == "{}":
		return nil, configError("routing requires at least one setting")
	}
	config := &Config{Schema: "stogas.key-config.compiled.v1", CompilerVersion: CompilerVersion, Access: doc.Access, Input: doc.Input, Output: doc.Output, Timeouts: doc.Timeouts,
		Routing: Routing{Fallbacks: DefaultFallbacks}}
	source := &Source{Config: config, Digest: d.digest, Delegation: doc.Delegation, work: compiler.work()}
	source.settings = settingsMask(d.ownSections())

	if doc.Routing != nil {
		sorts := doc.Routing.Sort
		if doc.Routing.Filter != nil || sorts != nil {
			filter := ""
			if doc.Routing.Filter != nil {
				filter = *doc.Routing.Filter
			}
			if doc.Routing.Filter != nil && strings.TrimSpace(filter) == "" {
				return nil, configError("routing filter must not be empty")
			}
			if filter != "" || len(sorts) > 0 {
				config.Routing.Query, err = compileRouting(filter, sorts, compiler)
				if err != nil {
					return nil, err
				}
			}
		}
		if doc.Routing.Nodes != nil {
			config.Routing.Nodes = []*NodeLists{doc.Routing.Nodes}
		}
		if doc.Routing.Retries != nil {
			config.Routing.Retries = *doc.Routing.Retries
		}
		if doc.Routing.Fallbacks != nil {
			config.Routing.Fallbacks = *doc.Routing.Fallbacks
		}
		if affinity := doc.Routing.Affinity; affinity != nil {
			if *affinity != AffinityConversation && *affinity != AffinityNone {
				return nil, configError("routing.affinity must be conversation or none")
			}
			config.Routing.Affinity = *affinity
		}
		if order := doc.Routing.FallbackOrder; order != nil {
			if !validFallbackOrder(*order) {
				return nil, errFallbackOrder
			}
			config.Routing.FallbackOrder = *order
		}
		if missing := doc.Routing.MissingEncryptionKeys; missing != nil {
			if !validMissingEncryptionKeys(*missing) {
				return nil, configError("routing.missingEncryptionKeys must be skip or refuse")
			}
			config.Routing.MissingEncryptionKeys = *missing
		}
		config.Routing.DropParameters = doc.Routing.DropParameters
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
	source.Limits, source.each, err = compileLimits(doc.Limits, compiler)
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
		// decides the order of candidates.
		orders := rule.Value.settings & (permissionSort | permissionAffinity | permissionFallbackOrder)
		if again := orders & ordered; again != 0 {
			return nil, configError("set %s in one rule at most", again.sectionNames()[0])
		}
		ordered |= orders
		if orders&permissionAffinity != 0 {
			source.defaultAffinity = rule.Value.takeAffinity(rule.Name)
		}
		if orders&permissionSort != 0 {
			source.defaultOrdering = rule.Value.takeOrdering(rule.Name)
		}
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

// compileProcessing compiles an object of processing sections, which holds at least one.
func compileProcessing(raw []byte) (*Processing, error) {
	var doc processingBody
	if err := decodeStrict(raw, &doc); err != nil {
		return nil, configError("invalid source configuration: %v", err)
	}
	if err := validateSourceMembers(raw, "", reflect.TypeOf(doc)); err != nil {
		return nil, err
	}
	var pacing *Pacing
	// An empty pacing paces nothing, as an empty redaction redacts nothing, and replaces defaults.
	if set := doc.Pacing; set != nil {
		pacing = &Pacing{}
		if set.IntervalMilliseconds != nil {
			// Zero is outside the range, so a policy leaves the interval out to send without one.
			if pacing.IntervalMilliseconds = *set.IntervalMilliseconds; pacing.IntervalMilliseconds == 0 {
				return nil, errPacingInterval
			}
		}
	}
	result := &Processing{Classification: doc.Classification, TextExtraction: doc.TextExtraction, Export: doc.Export, Pacing: pacing, Screening: doc.Screening, Instructions: doc.Instructions}
	if doc.PromptCaching != nil {
		if err := validatePromptCaching(*doc.PromptCaching); err != nil {
			return nil, err
		}
		result.PromptCaching = *doc.PromptCaching
	}
	if doc.Redaction != nil {
		var err error
		if result.Redaction, err = doc.Redaction.Config(); err != nil {
			return nil, configError("%v", err)
		}
	}
	return result, result.validate()
}

// encoding/json accepts case-insensitive aliases even with
// DisallowUnknownFields. Use the declared JSON tags as the sole field list,
// keeping source validation identical in Go, WASM, and the JSON Schema editor.
// RawMessage sections retain their own typed validation at their owner. path
// names raw's place in the policy.
func validateSourceMembers(raw []byte, path string, shape reflect.Type) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	var visit func(any, string, reflect.Type) error
	visit = func(value any, path string, shape reflect.Type) error {
		for shape != nil && shape.Kind() == reflect.Pointer {
			shape = shape.Elem()
		}
		if shape == reflect.TypeFor[json.RawMessage]() {
			shape = nil
		}
		switch value := value.(type) {
		case nil:
			return configError("source policy fields cannot be null")
		case map[string]any:
			for name, child := range value {
				childPath := strings.TrimPrefix(path+"."+name, ".")
				var childShape reflect.Type
				if shape != nil {
					switch shape.Kind() {
					case reflect.Struct:
						childShape = sourceJSONFields(shape)[name]
						if childShape == nil {
							return configError("unknown policy field %q", name)
						}
						// An empty text reads as a setting that the policy leaves out, so a secret that a
						// deployment forgot to fill in would turn its protection off.
						if child == "" {
							return configError("%s must not be empty", childPath)
						}
					case reflect.Map:
						childShape = shape.Elem()
					}
				}
				if err := visit(child, childPath, childShape); err != nil {
					return err
				}
			}
		case []any:
			var childShape reflect.Type
			if shape != nil && (shape.Kind() == reflect.Slice || shape.Kind() == reflect.Array) {
				childShape = shape.Elem()
			}
			for i, child := range value {
				if err := visit(child, path+"["+strconv.Itoa(i)+"]", childShape); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return visit(value, path, shape)
}

var sourceFieldShapes sync.Map // reflect.Type -> immutable map of JSON tags

func sourceJSONFields(shape reflect.Type) map[string]reflect.Type {
	if fields, ok := sourceFieldShapes.Load(shape); ok {
		return fields.(map[string]reflect.Type)
	}
	fields := make(map[string]reflect.Type, shape.NumField())
	for field := range shape.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Anonymous && name == "" {
			maps.Copy(fields, sourceJSONFields(field.Type))
			continue
		}
		if field.PkgPath != "" || name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = field.Type
	}
	stored, _ := sourceFieldShapes.LoadOrStore(shape, fields)
	return stored.(map[string]reflect.Type)
}
